#define _GNU_SOURCE
#include "bd_core.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#ifdef __linux__
#include <elf.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#endif

// ============================================================================
// Local JSON string-builder helpers (heap-backed bd_strbuf)
// ============================================================================

static inline void bd_sb_init(bd_strbuf *sb) { bd_sb_init_heap(sb, 1024u); }
static inline void bd_sb_free(bd_strbuf *sb) { bd_sb_free_heap(sb); }
static inline void bd_sb_puts(bd_strbuf *sb, const char *s, int heap) { bd_sb_append(sb, s, heap); }

static void sb_append_json_str(bd_strbuf *sb, const char *s, size_t n) {
    bd_sb_putc(sb, '"', 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  bd_sb_puts(sb, "\\\"", 1); break;
            case '\\': bd_sb_puts(sb, "\\\\", 1); break;
            case '\b': bd_sb_puts(sb, "\\b", 1);  break;
            case '\f': bd_sb_puts(sb, "\\f", 1);  break;
            case '\n': bd_sb_puts(sb, "\\n", 1);  break;
            case '\r': bd_sb_puts(sb, "\\r", 1);  break;
            case '\t': bd_sb_puts(sb, "\\t", 1);  break;
            default:
                if (c < 0x20u) {
                    bd_sb_printf(sb, 1, "\\u%04x", (unsigned)c);
                } else {
                    bd_sb_putc(sb, (char)c, 1);
                }
                break;
        }
    }
    bd_sb_putc(sb, '"', 1);
}

static int32_t copy_sb_out(const bd_strbuf *sb, uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (!out_len) return -1;
    *out_len = (uint64_t)sb->len;
    if (!out_buf || out_cap == 0) return -2;
    if (sb->len > out_cap) return -2;
    if (sb->len > 0) memcpy(out_buf, sb->data, sb->len);
    return 0;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

// ============================================================================
// 1. Host tool lookup on PATH (for `blooddec doctor` / `verify_reconstruction`)
// ============================================================================

static int find_in_path(const char *tool, char *resolved, size_t cap) {
    if (!tool || !tool[0] || strchr(tool, '/') != NULL) return 0;
    const char *path_env = getenv("PATH");
    if (!path_env) path_env = "/usr/local/bin:/usr/bin:/bin";
    const char *p = path_env;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
        if (dlen > 0 && dlen + 1 + strlen(tool) + 1 < cap) {
            memcpy(resolved, p, dlen);
            resolved[dlen] = '/';
            strcpy(resolved + dlen + 1, tool);
            if (access(resolved, X_OK) == 0) {
                struct stat st;
                if (stat(resolved, &st) == 0 && S_ISREG(st.st_mode)) {
                    return 1;
                }
            }
        }
        if (!colon) break;
        p = colon + 1;
    }
    return 0;
}

int32_t bd_api_check_tool(
    const uint8_t *name, size_t name_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!out_len) return -1;
    *out_len = 0;
    if (!name || name_len == 0 || name_len >= 128) return -1;
    char tname[128];
    memcpy(tname, name, name_len);
    tname[name_len] = '\0';

    char resolved[1024];
    if (!find_in_path(tname, resolved, sizeof(resolved))) {
        return 1; // not found (not an error)
    }
    size_t rlen = strlen(resolved);
    *out_len = (uint64_t)rlen;
    if (!out_buf || rlen > out_cap) return -2;
    memcpy(out_buf, resolved, rlen);
    return 0;
}

// ============================================================================
// 2. Static Container Inspector & Extractor (ZIP/APK/JAR/IPA/MSIX + Unix ar)
// ============================================================================

static uint16_t rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static const char *classify_member_kind(const char *name, size_t nlen) {
    if (nlen >= 3 && strncasecmp(name + nlen - 3, ".so", 3) == 0) return "native_elf";
    if (nlen >= 4 && strncasecmp(name + nlen - 4, ".dll", 4) == 0) return "native_pe";
    if (nlen >= 4 && strncasecmp(name + nlen - 4, ".exe", 4) == 0) return "native_pe";
    if (nlen >= 6 && strncasecmp(name + nlen - 6, ".dylib", 6) == 0) return "native_macho";
    if (nlen >= 2 && strncasecmp(name + nlen - 2, ".o", 2) == 0) return "object_file";
    if (nlen >= 4 && strncasecmp(name + nlen - 4, ".dex", 4) == 0) return "android_dex";
    if (nlen >= 6 && strncasecmp(name + nlen - 6, ".class", 6) == 0) return "jvm_class";
    if (nlen >= 4 && strncasecmp(name + nlen - 4, ".jar", 4) == 0) return "jvm_jar";
    if (nlen >= 3 && strncasecmp(name + nlen - 3, ".js", 3) == 0) return "javascript";
    if (nlen >= 5 && strncasecmp(name + nlen - 5, ".json", 5) == 0) return "json";
    if (nlen >= 4 && strncasecmp(name + nlen - 4, ".xml", 4) == 0) return "xml";
    if (nlen >= 4 && strncasecmp(name + nlen - 4, ".pdb", 4) == 0) return "pdb_debug";
    if (nlen >= 5 && strncasecmp(name + nlen - 5, ".wasm", 5) == 0) return "wasm";
    // Shared library versioned suffix e.g. libfoo.so.1
    if (nlen >= 5) {
        for (size_t i = 0; i + 4 < nlen; i++) {
            if (name[i] == '.' && name[i + 1] == 's' && name[i + 2] == 'o' && name[i + 3] == '.') {
                return "native_elf";
            }
        }
    }
    return "asset";
}

static int write_all_file(const char *path, const uint8_t *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int inflate_zip_to_file(const uint8_t *src, size_t src_len, size_t expected_out, const char *out_path, size_t *written_out) {
    // Hard safety cap: 128 MiB to prevent zip-bomb OOM/disk exhaustion
    const size_t MAX_DECOMP = 128u * 1024u * 1024u;
    if (expected_out > MAX_DECOMP) return -3;

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
        close(fd);
        return -2;
    }
    zs.next_in = (Bytef *)(uintptr_t)src;
    zs.avail_in = (uInt)(src_len > 0xffffffffu ? 0xffffffffu : src_len);

    uint8_t chunk[32768];
    size_t total_written = 0;
    int rc = 0;
    for (;;) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        int zret = inflate(&zs, Z_NO_FLUSH);
        size_t have = sizeof(chunk) - zs.avail_out;
        if (have > 0) {
            if (total_written + have > MAX_DECOMP) {
                rc = -3;
                break;
            }
            size_t off = 0;
            while (off < have) {
                ssize_t w = write(fd, chunk + off, have - off);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    rc = -1;
                    break;
                }
                off += (size_t)w;
            }
            if (rc != 0) break;
            total_written += have;
        }
        if (zret == Z_STREAM_END) break;
        if (zret != Z_OK) {
            rc = -2;
            break;
        }
    }
    inflateEnd(&zs);
    close(fd);
    if (rc != 0) {
        unlink(out_path);
        return rc;
    }
    if (written_out) *written_out = total_written;
    return 0;
}

int32_t bd_api_inspect_container(
    const uint8_t *data, size_t len,
    const uint8_t *extract_member, size_t extract_len,
    const uint8_t *out_path, size_t out_path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!data || !out_len) return -1;
    bd_strbuf sb;
    bd_sb_init(&sb);

    char want_member[512];
    char dst_path[1024];
    int do_extract = 0;
    want_member[0] = '\0';
    dst_path[0] = '\0';
    if (extract_member && extract_len > 0 && extract_len < sizeof(want_member) &&
        out_path && out_path_len > 0 && out_path_len < sizeof(dst_path)) {
        memcpy(want_member, extract_member, extract_len);
        want_member[extract_len] = '\0';
        memcpy(dst_path, out_path, out_path_len);
        dst_path[out_path_len] = '\0';
        do_extract = 1;
    }

    // ---- Case A: Unix `ar` archive ("!<arch>\n") ----
    if (len >= 8 && memcmp(data, "!<arch>\n", 8) == 0) {
        size_t pos = 8;
        const uint8_t *gnu_long = NULL;
        size_t gnu_long_len = 0;

        bd_sb_puts(&sb, "{\"format\":\"unix_ar\",\"members\":[", 1);
        int first = 1;
        uint32_t total_members = 0;
        uint32_t native_count = 0;
        int extracted = 0;
        size_t extracted_bytes = 0;
        const char *extract_err = NULL;

        while (pos + 60 <= len) {
            const uint8_t *hdr = data + pos;
            if (hdr[58] != '`' || hdr[59] != '\n') break;
            char size_str[11];
            memcpy(size_str, hdr + 48, 10);
            size_str[10] = '\0';
            uint64_t msize = (uint64_t)strtoull(size_str, NULL, 10);
            size_t data_off = pos + 60;
            if (msize > len - data_off) break;

            char name_buf[512];
            size_t nlen = 0;
            if (hdr[0] == '/' && hdr[1] == ' ') {
                // Symbol table, skip
                pos = data_off + (size_t)msize + ((msize & 1u) ? 1u : 0u);
                continue;
            } else if (hdr[0] == '/' && hdr[1] == '/') {
                gnu_long = data + data_off;
                gnu_long_len = (size_t)msize;
                pos = data_off + (size_t)msize + ((msize & 1u) ? 1u : 0u);
                continue;
            } else if (hdr[0] == '/' && hdr[1] >= '0' && hdr[1] <= '9' && gnu_long) {
                char off_s[16];
                memcpy(off_s, hdr + 1, 15);
                off_s[15] = '\0';
                size_t loff = (size_t)strtoull(off_s, NULL, 10);
                while (loff < gnu_long_len && nlen + 1 < sizeof(name_buf)) {
                    uint8_t c = gnu_long[loff++];
                    if (c == '/' || c == '\n' || c == '\0') break;
                    name_buf[nlen++] = (char)c;
                }
            } else {
                size_t k = 16;
                while (k > 0 && (hdr[k - 1] == ' ' || hdr[k - 1] == '/')) k--;
                if (k >= sizeof(name_buf)) k = sizeof(name_buf) - 1;
                memcpy(name_buf, hdr, k);
                nlen = k;
            }
            name_buf[nlen] = '\0';

            const char *kind = classify_member_kind(name_buf, nlen);
            if (msize >= 4 && memcmp(data + data_off, "\x7f""ELF", 4) == 0) {
                kind = "native_elf";
            }
            if (strncmp(kind, "native_", 7) == 0 || strcmp(kind, "object_file") == 0) {
                native_count++;
            }

            if (total_members < 500) {
                if (!first) bd_sb_putc(&sb, ',', 1);
                first = 0;
                bd_sb_puts(&sb, "{\"name\":", 1);
                sb_append_json_str(&sb, name_buf, nlen);
                bd_sb_printf(&sb, 1, ",\"size\":%llu,\"compressed_size\":%llu,\"method\":\"stored\",\"kind\":",
                             (unsigned long long)msize, (unsigned long long)msize);
                sb_append_json_str(&sb, kind, strlen(kind));
                bd_sb_putc(&sb, '}', 1);
            }
            total_members++;

            if (do_extract && !extracted && nlen == extract_len && memcmp(name_buf, want_member, nlen) == 0) {
                if (write_all_file(dst_path, data + data_off, (size_t)msize) == 0) {
                    extracted = 1;
                    extracted_bytes = (size_t)msize;
                } else {
                    extract_err = "failed to write extracted ar member";
                }
            }

            pos = data_off + (size_t)msize + ((msize & 1u) ? 1u : 0u);
        }

        bd_sb_printf(&sb, 1, "],\"total_members\":%u,\"native_candidates\":%u", total_members, native_count);
        if (do_extract) {
            bd_sb_printf(&sb, 1, ",\"extracted\":%s,\"extracted_bytes\":%zu,\"out_path\":",
                         extracted ? "true" : "false", extracted_bytes);
            sb_append_json_str(&sb, dst_path, strlen(dst_path));
            if (!extracted) {
                const char *err = extract_err ? extract_err : "member not found in ar archive";
                bd_sb_puts(&sb, ",\"extract_error\":", 1);
                sb_append_json_str(&sb, err, strlen(err));
            }
        }
        bd_sb_puts(&sb, ",\"limitations\":[\"Static archive inspection only; nothing executed.\"]}", 1);
        int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
        bd_sb_free(&sb);
        return rc;
    }

    // ---- Case B: ZIP / APK / JAR / IPA / MSIX ----
    // Locate EOCD signature 0x06054b50 near EOF
    if (len >= 22) {
        size_t min_eocd = (len > 65557u) ? (len - 65557u) : 0u;
        size_t eocd_pos = (size_t)-1;
        for (size_t p = len - 22; ; p--) {
            if (rd32le(data + p) == 0x06054b50u) {
                uint16_t comment_len = rd16le(data + p + 20);
                if (p + 22u + comment_len == len) {
                    eocd_pos = p;
                    break;
                }
            }
            if (p == min_eocd) break;
        }

        if (eocd_pos != (size_t)-1) {
            uint16_t total_entries = rd16le(data + eocd_pos + 10);
            uint32_t cd_size = rd32le(data + eocd_pos + 12);
            uint32_t cd_off = rd32le(data + eocd_pos + 16);

            if ((uint64_t)cd_off + (uint64_t)cd_size <= len) {
                // Classify high-level container subtype (apk/jar/ipa/zip)
                int has_manifest_apk = 0, has_dex = 0, has_meta_inf = 0, has_payload_app = 0;
                size_t scan = cd_off;
                size_t cd_end = (size_t)cd_off + (size_t)cd_size;
                uint32_t parsed = 0;
                while (scan + 46 <= cd_end && parsed < total_entries) {
                    if (rd32le(data + scan) != 0x02014b50u) break;
                    uint16_t nl = rd16le(data + scan + 28);
                    uint16_t xl = rd16le(data + scan + 30);
                    uint16_t cl = rd16le(data + scan + 32);
                    if (scan + 46u + nl + xl + cl > cd_end) break;
                    const char *nm = (const char *)(data + scan + 46);
                    if (nl == 19 && memcmp(nm, "AndroidManifest.xml", 19) == 0) has_manifest_apk = 1;
                    if (nl >= 4 && memcmp(nm + nl - 4, ".dex", 4) == 0) has_dex = 1;
                    if (nl >= 20 && memcmp(nm, "META-INF/MANIFEST.MF", 20) == 0) has_meta_inf = 1;
                    if (nl >= 8 && memcmp(nm, "Payload/", 8) == 0) has_payload_app = 1;
                    scan += 46u + nl + xl + cl;
                    parsed++;
                }

                const char *fmt = "zip";
                if (has_manifest_apk || has_dex) fmt = "apk";
                else if (has_payload_app) fmt = "ipa";
                else if (has_meta_inf) fmt = "jar";

                bd_sb_puts(&sb, "{\"format\":", 1);
                sb_append_json_str(&sb, fmt, strlen(fmt));
                bd_sb_puts(&sb, ",\"members\":[", 1);

                scan = cd_off;
                int first = 1;
                uint32_t total_members = 0;
                uint32_t native_count = 0;
                int extracted = 0;
                size_t extracted_bytes = 0;
                const char *extract_err = NULL;

                while (scan + 46 <= cd_end && total_members < total_entries) {
                    if (rd32le(data + scan) != 0x02014b50u) break;
                    uint16_t method = rd16le(data + scan + 10);
                    uint32_t crc32_v = rd32le(data + scan + 16);
                    uint32_t comp_sz = rd32le(data + scan + 20);
                    uint32_t uncomp_sz = rd32le(data + scan + 24);
                    uint16_t nl = rd16le(data + scan + 28);
                    uint16_t xl = rd16le(data + scan + 30);
                    uint16_t cl = rd16le(data + scan + 32);
                    uint32_t lfh_off = rd32le(data + scan + 42);
                    if (scan + 46u + nl + xl + cl > cd_end) break;

                    const char *nm = (const char *)(data + scan + 46);
                    const char *kind = classify_member_kind(nm, nl);
                    if (strncmp(kind, "native_", 7) == 0 || strcmp(kind, "object_file") == 0) {
                        native_count++;
                    }

                    if (total_members < 500) {
                        if (!first) bd_sb_putc(&sb, ',', 1);
                        first = 0;
                        bd_sb_puts(&sb, "{\"name\":", 1);
                        sb_append_json_str(&sb, nm, nl);
                        bd_sb_printf(&sb, 1, ",\"size\":%u,\"compressed_size\":%u,\"crc32\":\"0x%08x\",\"method\":\"%s\",\"kind\":",
                                     uncomp_sz, comp_sz, crc32_v,
                                     method == 0 ? "stored" : (method == 8 ? "deflate" : "other"));
                        sb_append_json_str(&sb, kind, strlen(kind));
                        bd_sb_putc(&sb, '}', 1);
                    }

                    if (do_extract && !extracted && nl == extract_len && memcmp(nm, want_member, nl) == 0) {
                        if ((uint64_t)lfh_off + 30u <= len && rd32le(data + lfh_off) == 0x04034b50u) {
                            uint16_t l_nl = rd16le(data + lfh_off + 26);
                            uint16_t l_xl = rd16le(data + lfh_off + 28);
                            uint64_t payload_off = (uint64_t)lfh_off + 30u + l_nl + l_xl;
                            if (payload_off + comp_sz <= len) {
                                if (method == 0) {
                                    if (write_all_file(dst_path, data + payload_off, comp_sz) == 0) {
                                        extracted = 1;
                                        extracted_bytes = comp_sz;
                                    } else {
                                        extract_err = "failed to write stored ZIP member";
                                    }
                                } else if (method == 8) {
                                    int irc = inflate_zip_to_file(data + payload_off, comp_sz, uncomp_sz, dst_path, &extracted_bytes);
                                    if (irc == 0) {
                                        extracted = 1;
                                    } else if (irc == -3) {
                                        extract_err = "decompressed member exceeds 128 MiB safety cap";
                                    } else {
                                        extract_err = "zlib inflate failed for ZIP member";
                                    }
                                } else {
                                    extract_err = "unsupported ZIP compression method (only stored/deflate supported)";
                                }
                            } else {
                                extract_err = "corrupt ZIP local file header bounds";
                            }
                        } else {
                            extract_err = "invalid ZIP local file header";
                        }
                    }

                    scan += 46u + nl + xl + cl;
                    total_members++;
                }

                bd_sb_printf(&sb, 1, "],\"total_members\":%u,\"native_candidates\":%u", total_members, native_count);
                if (do_extract) {
                    bd_sb_printf(&sb, 1, ",\"extracted\":%s,\"extracted_bytes\":%zu,\"out_path\":",
                                 extracted ? "true" : "false", extracted_bytes);
                    sb_append_json_str(&sb, dst_path, strlen(dst_path));
                    if (!extracted) {
                        const char *err = extract_err ? extract_err : "member not found in ZIP archive";
                        bd_sb_puts(&sb, ",\"extract_error\":", 1);
                        sb_append_json_str(&sb, err, strlen(err));
                    }
                }
                bd_sb_puts(&sb, ",\"limitations\":[", 1);
                if (total_members > 500) {
                    bd_sb_puts(&sb, "\"Member listing capped at 500 entries; extraction still searches all entries.\",", 1);
                }
                bd_sb_puts(&sb, "\"Static container inspection only (stored/deflate); encrypted ZIP entries and ZIP64 >4GiB offsets are not decrypted/expanded.\"]}", 1);
                int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
                bd_sb_free(&sb);
                return rc;
            }
        }
    }

    // ---- Case C: Single-file magic identification ----
    const char *magic_fmt = "unknown";
    if (len >= 4 && memcmp(data, "\x7f""ELF", 4) == 0) magic_fmt = "elf";
    else if (len >= 2 && data[0] == 'M' && data[1] == 'Z') magic_fmt = "pe";
    else if (len >= 4 && (rd32le(data) == 0xfeedfacfu || rd32le(data) == 0xfeedfaceu || rd32le(data) == 0xcafebabeu)) magic_fmt = "macho_or_java";
    else if (len >= 4 && memcmp(data, "dex\n", 4) == 0) magic_fmt = "android_dex";
    else if (len >= 2 && data[0] == 0x1fu && data[1] == 0x8bu) magic_fmt = "gzip";
    else if (len >= 16 && memcmp(data, "SQLite format 3\0", 16) == 0) magic_fmt = "sqlite3";
    else if (len >= 4 && memcmp(data, "\0asm", 4) == 0) magic_fmt = "wasm";

    bd_sb_puts(&sb, "{\"format\":", 1);
    sb_append_json_str(&sb, magic_fmt, strlen(magic_fmt));
    bd_sb_printf(&sb, 1, ",\"members\":[],\"total_members\":0,\"native_candidates\":%d,\"size\":%zu,\"limitations\":[\"File is not a ZIP/APK/JAR/IPA/ar container; identified by magic header only.\"]}",
                 (strcmp(magic_fmt, "elf") == 0 || strcmp(magic_fmt, "pe") == 0) ? 1 : 0, len);
    int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
    bd_sb_free(&sb);
    return rc;
}

int32_t bd_api_inspect_container_file(
    const uint8_t *path, size_t path_len,
    const uint8_t *extract_member, size_t extract_len,
    const uint8_t *out_path, size_t out_path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!path || path_len == 0 || path_len >= 1024 || !out_len) return -1;
    char pbuf[1024];
    memcpy(pbuf, path, path_len);
    pbuf[path_len] = '\0';
    int fd = open(pbuf, O_RDONLY);
    if (fd < 0) return -3;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return -3; }
    size_t fsz = (size_t)st.st_size;
    if (fsz == 0) {
        close(fd);
        static const uint8_t empty_b = 0;
        return bd_api_inspect_container(&empty_b, 0, extract_member, extract_len, out_path, out_path_len, out_buf, out_cap, out_len);
    }
    void *map = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return -3;
    int32_t rc = bd_api_inspect_container((const uint8_t *)map, fsz, extract_member, extract_len, out_path, out_path_len, out_buf, out_cap, out_len);
    munmap(map, fsz);
    return rc;
}

// ============================================================================
// 3. Reconstructed C Verifier (fork + execvp, NO shell, strict timeout)
// ============================================================================

static int run_child_capture(
    char *const argv[],
    uint32_t timeout_ms,
    char *out_stdout, size_t stdout_cap, size_t *stdout_len,
    char *out_stderr, size_t stderr_cap, size_t *stderr_len,
    int *exit_code_out,
    int *timed_out_out
) {
    *stdout_len = 0;
    *stderr_len = 0;
    *exit_code_out = -1;
    *timed_out_out = 0;

    int p_out[2], p_err[2];
    if (pipe(p_out) != 0) return -1;
    if (pipe(p_err) != 0) {
        close(p_out[0]); close(p_out[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(p_out[0]); close(p_out[1]);
        close(p_err[0]); close(p_err[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(p_out[1], STDOUT_FILENO);
        dup2(p_err[1], STDERR_FILENO);
        close(p_out[0]); close(p_out[1]);
        close(p_err[0]); close(p_err[1]);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }
#ifdef __linux__
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
#endif
        execvp(argv[0], argv);
        _exit(127);
    }

    close(p_out[1]);
    close(p_err[1]);
    fcntl(p_out[0], F_SETFL, O_NONBLOCK);
    fcntl(p_err[0], F_SETFL, O_NONBLOCK);

    uint64_t deadline = mono_ms() + (timeout_ms ? timeout_ms : 5000u);
    int out_open = 1, err_open = 1;
    int reaped = 0;
    int status = 0;

    while (out_open || err_open || !reaped) {
        struct pollfd fds[2];
        nfds_t nfds = 0;
        int idx_out = -1, idx_err = -1;
        if (out_open) {
            idx_out = (int)nfds;
            fds[nfds].fd = p_out[0];
            fds[nfds].events = POLLIN;
            nfds++;
        }
        if (err_open) {
            idx_err = (int)nfds;
            fds[nfds].fd = p_err[0];
            fds[nfds].events = POLLIN;
            nfds++;
        }

        uint64_t now = mono_ms();
        if (now >= deadline) {
            *timed_out_out = 1;
            kill(pid, SIGKILL);
            break;
        }
        int wait_ms = (int)((deadline - now) > 25u ? 25u : (deadline - now));
        if (nfds > 0) {
            int pr = poll(fds, nfds, wait_ms);
            if (pr > 0) {
                char tmp[1024];
                if (idx_out >= 0 && (fds[idx_out].revents & (POLLIN | POLLHUP))) {
                    ssize_t r = read(p_out[0], tmp, sizeof(tmp));
                    if (r > 0) {
                        size_t avail = (stdout_cap > *stdout_len) ? (stdout_cap - *stdout_len) : 0;
                        size_t cp = ((size_t)r < avail) ? (size_t)r : avail;
                        if (cp > 0) {
                            memcpy(out_stdout + *stdout_len, tmp, cp);
                            *stdout_len += cp;
                        }
                    } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                        out_open = 0;
                    }
                }
                if (idx_err >= 0 && (fds[idx_err].revents & (POLLIN | POLLHUP))) {
                    ssize_t r = read(p_err[0], tmp, sizeof(tmp));
                    if (r > 0) {
                        size_t avail = (stderr_cap > *stderr_len) ? (stderr_cap - *stderr_len) : 0;
                        size_t cp = ((size_t)r < avail) ? (size_t)r : avail;
                        if (cp > 0) {
                            memcpy(out_stderr + *stderr_len, tmp, cp);
                            *stderr_len += cp;
                        }
                    } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                        err_open = 0;
                    }
                }
            }
        } else {
            struct timespec slp = { 0, 5000000 };
            nanosleep(&slp, NULL);
        }

        if (!reaped) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) reaped = 1;
        }
    }

    close(p_out[0]);
    close(p_err[0]);
    if (!reaped) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    if (WIFEXITED(status)) *exit_code_out = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) *exit_code_out = 128 + WTERMSIG(status);
    return 0;
}

int32_t bd_api_verify_c(
    const uint8_t *c_file, size_t c_file_len,
    const uint8_t *harness_file, size_t harness_file_len,
    uint32_t timeout_ms,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!c_file || c_file_len == 0 || c_file_len >= 1024 || !out_len) return -1;
    if (harness_file_len >= 1024) return -1;

    char c_path[1024];
    memcpy(c_path, c_file, c_file_len);
    c_path[c_file_len] = '\0';

    char h_path[1024];
    h_path[0] = '\0';
    if (harness_file && harness_file_len > 0) {
        memcpy(h_path, harness_file, harness_file_len);
        h_path[harness_file_len] = '\0';
    }

    char cc_path[1024];
    if (!find_in_path("clang", cc_path, sizeof(cc_path)) &&
        !find_in_path("gcc", cc_path, sizeof(cc_path)) &&
        !find_in_path("cc", cc_path, sizeof(cc_path))) {
        bd_strbuf sb;
        bd_sb_init(&sb);
        bd_sb_puts(&sb, "{\"compiled\":false,\"passed\":false,\"error\":\"no C compiler (clang/gcc/cc) found in PATH\"}", 1);
        int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
        bd_sb_free(&sb);
        return rc;
    }

    char tmp_dir[] = "/tmp/blooddec_verify_XXXXXX";
    if (!mkdtemp(tmp_dir)) return -1;
    char out_exe[1100];
    snprintf(out_exe, sizeof(out_exe), "%s/verify_bin", tmp_dir);

    uint64_t t0 = mono_ms();
    char *cc_argv[8];
    int argc = 0;
    cc_argv[argc++] = cc_path;
    cc_argv[argc++] = "-O2";
    cc_argv[argc++] = "-Wall";
    cc_argv[argc++] = c_path;
    if (h_path[0]) cc_argv[argc++] = h_path;
    cc_argv[argc++] = "-o";
    cc_argv[argc++] = out_exe;
    cc_argv[argc] = NULL;

    char c_out[4096], c_err[8192];
    size_t c_out_len = 0, c_err_len = 0;
    int c_rc = -1, c_to = 0;
    run_child_capture(cc_argv, timeout_ms ? timeout_ms : 10000u, c_out, sizeof(c_out), &c_out_len, c_err, sizeof(c_err), &c_err_len, &c_rc, &c_to);

    bd_strbuf sb;
    bd_sb_init(&sb);

    if (c_to || c_rc != 0) {
        unlink(out_exe);
        rmdir(tmp_dir);
        bd_sb_printf(&sb, 1, "{\"compiled\":false,\"passed\":false,\"compiler\":");
        sb_append_json_str(&sb, cc_path, strlen(cc_path));
        bd_sb_printf(&sb, 1, ",\"compile_exit_code\":%d,\"timed_out\":%s,\"compile_stderr\":",
                     c_rc, c_to ? "true" : "false");
        sb_append_json_str(&sb, c_err, c_err_len);
        bd_sb_printf(&sb, 1, ",\"elapsed_ms\":%llu}", (unsigned long long)(mono_ms() - t0));
        int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
        bd_sb_free(&sb);
        return rc;
    }

    char *run_argv[2] = { out_exe, NULL };
    char r_out[8192], r_err[4096];
    size_t r_out_len = 0, r_err_len = 0;
    int r_rc = -1, r_to = 0;
    uint32_t run_to = (timeout_ms > 0 && timeout_ms <= 30000u) ? timeout_ms : 5000u;
    run_child_capture(run_argv, run_to, r_out, sizeof(r_out), &r_out_len, r_err, sizeof(r_err), &r_err_len, &r_rc, &r_to);

    unlink(out_exe);
    rmdir(tmp_dir);

    int passed = (!r_to && r_rc == 0) ? 1 : 0;
    bd_sb_puts(&sb, "{\"compiled\":true,\"passed\":", 1);
    bd_sb_puts(&sb, passed ? "true" : "false", 1);
    bd_sb_puts(&sb, ",\"compiler\":", 1);
    sb_append_json_str(&sb, cc_path, strlen(cc_path));
    bd_sb_printf(&sb, 1, ",\"exit_code\":%d,\"timed_out\":%s,\"stdout\":", r_rc, r_to ? "true" : "false");
    sb_append_json_str(&sb, r_out, r_out_len);
    bd_sb_puts(&sb, ",\"stderr\":", 1);
    sb_append_json_str(&sb, r_err, r_err_len);
    bd_sb_puts(&sb, ",\"compile_stderr\":", 1);
    sb_append_json_str(&sb, c_err, c_err_len);
    bd_sb_printf(&sb, 1, ",\"elapsed_ms\":%llu,\"limitations\":[\"Executes compiled harness locally with PR_SET_NO_NEW_PRIVS and wall-clock timeout; stdout capped at 8 KiB.\"]}",
                 (unsigned long long)(mono_ms() - t0));

    int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
    bd_sb_free(&sb);
    return rc;
}

// ============================================================================
// 4. Read-Only Dynamic Trace (Linux ptrace breakpoint + regs + memory snapshot)
// ============================================================================

#ifdef __linux__
static uint64_t find_proc_load_base(pid_t pid, const char *exe_basename) {
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(maps_path, "r");
    if (!f) return 0;
    char line[1024];
    uint64_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0, off = 0;
        char perms[8];
        if (sscanf(line, "%llx-%llx %7s %llx", &start, &end, perms, &off) == 4) {
            if (off == 0 && exe_basename && strstr(line, exe_basename) != NULL) {
                base = (uint64_t)start;
                break;
            }
            if (base == 0 && off == 0 && strchr(line, '/') != NULL) {
                // Fallback to first file-backed mapping at offset 0
                base = (uint64_t)start;
            }
        }
    }
    fclose(f);
    return base;
}

static int ptrace_read_bytes(pid_t pid, uint64_t addr, uint8_t *dst, size_t len) {
    size_t i = 0;
    while (i < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(addr + i), NULL);
        if (word == -1 && errno != 0) return -1;
        size_t chunk = (len - i < sizeof(long)) ? (len - i) : sizeof(long);
        memcpy(dst + i, &word, chunk);
        i += chunk;
    }
    return 0;
}
#endif

int32_t bd_api_trace_run(
    const uint8_t *bin_path, size_t bin_path_len,
    const uint8_t *args_nul, size_t args_nul_len,
    const uint64_t *bp_vaddrs, size_t n_bps,
    uint32_t is_pie,
    uint64_t read_mem_addr, uint32_t read_mem_len,
    uint32_t max_hits, uint32_t timeout_ms,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!bin_path || bin_path_len == 0 || bin_path_len >= 1024 || !out_len) return -1;

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    char bpath[1024];
    memcpy(bpath, bin_path, bin_path_len);
    bpath[bin_path_len] = '\0';

    if (access(bpath, X_OK) != 0) {
        bd_strbuf sb;
        bd_sb_init(&sb);
        bd_sb_puts(&sb, "{\"ok\":false,\"error\":\"target binary is not executable or does not exist\"}", 1);
        int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
        bd_sb_free(&sb);
        return rc;
    }

    // Parse NUL-separated extra argv strings (max 32 args)
    char args_copy[4096];
    char *argv[34];
    int argc = 0;
    argv[argc++] = bpath;
    if (args_nul && args_nul_len > 0) {
        size_t clen = args_nul_len < sizeof(args_copy) - 1 ? args_nul_len : sizeof(args_copy) - 1;
        memcpy(args_copy, args_nul, clen);
        args_copy[clen] = '\0';
        size_t pos = 0;
        while (pos < clen && argc < 33) {
            if (args_copy[pos] != '\0') {
                argv[argc++] = args_copy + pos;
            }
            while (pos < clen && args_copy[pos] != '\0') pos++;
            pos++;
        }
    }
    argv[argc] = NULL;

    if (n_bps > 16) n_bps = 16;
    if (max_hits == 0) max_hits = 1;
    if (max_hits > 32) max_hits = 32;
    if (timeout_ms == 0) timeout_ms = 3000;
    if (timeout_ms > 15000) timeout_ms = 15000;
    if (read_mem_len > 256) read_mem_len = 256;

    uint64_t t0 = mono_ms();
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(126);
        raise(SIGSTOP);
        execv(bpath, argv);
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        return -1;
    }

    // Advance past execv stop so /proc/<pid>/maps reflects the target binary
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(uintptr_t)PTRACE_O_TRACEEXEC);
    ptrace(PTRACE_CONT, pid, 0, 0);
    if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        bd_strbuf sb;
        bd_sb_init(&sb);
        bd_sb_puts(&sb, "{\"ok\":false,\"error\":\"tracee failed to start under ptrace\"}", 1);
        int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
        bd_sb_free(&sb);
        return rc;
    }

    const char *slash = strrchr(bpath, '/');
    const char *base_name = slash ? (slash + 1) : bpath;
    uint64_t load_base = is_pie ? find_proc_load_base(pid, base_name) : 0ull;

    // Arm breakpoints
    typedef struct {
        uint64_t vaddr;
        uint64_t rt_addr;
        long orig_word;
        int armed;
    } bp_slot;
    bp_slot bps[16];
    memset(bps, 0, sizeof(bps));
    for (size_t i = 0; i < n_bps; i++) {
        bps[i].vaddr = bp_vaddrs[i];
        bps[i].rt_addr = load_base + bp_vaddrs[i];
        errno = 0;
        long orig = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)bps[i].rt_addr, NULL);
        if (!(orig == -1 && errno != 0)) {
            bps[i].orig_word = orig;
#if defined(__x86_64__)
            long patched = (orig & ~0xffl) | 0xccl;
#elif defined(__aarch64__)
            long patched = (orig & ~0xffffffffl) | 0xd4200000l;
#endif
            if (ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)bps[i].rt_addr, (void *)(uintptr_t)patched) == 0) {
                bps[i].armed = 1;
            }
        }
    }

    bd_strbuf sb;
    bd_sb_init(&sb);
    bd_sb_printf(&sb, 1, "{\"ok\":true,\"load_base\":\"0x%llx\",\"hits\":[", (unsigned long long)load_base);

    uint32_t hit_count = 0;
    int timed_out = 0;
    int exited = 0;
    int exit_code = -1;
    uint64_t deadline = mono_ms() + timeout_ms;
    long poll_ns = 50000L; // start at 50 us, double up to 1 ms

    ptrace(PTRACE_CONT, pid, 0, 0);

    while (hit_count < max_hits) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == 0) {
            if (mono_ms() >= deadline) {
                timed_out = 1;
                break;
            }
            struct timespec slp = { 0, poll_ns };
            nanosleep(&slp, NULL);
            if (poll_ns < 1000000L) poll_ns <<= 1;
            continue;
        }
        poll_ns = 50000L;
        if (w != pid) break;
        if (WIFEXITED(status)) {
            exited = 1;
            exit_code = WEXITSTATUS(status);
            break;
        }
        if (WIFSIGNALED(status)) {
            exited = 1;
            exit_code = 128 + WTERMSIG(status);
            break;
        }
        if (!WIFSTOPPED(status)) break;

        int sig = WSTOPSIG(status);
        if (sig != SIGTRAP) {
            // Deliver non-breakpoint signals (e.g. SIGCHLD) or stop on fatal
            if (sig == SIGSEGV || sig == SIGILL || sig == SIGFPE || sig == SIGABRT) {
                exit_code = 128 + sig;
                break;
            }
            ptrace(PTRACE_CONT, pid, 0, (void *)(uintptr_t)sig);
            continue;
        }

        struct user_regs_struct regs;
        struct iovec iov = { &regs, sizeof(regs) };
        if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov) != 0) break;

#if defined(__x86_64__)
        uint64_t pc = (uint64_t)regs.rip - 1ull;
#elif defined(__aarch64__)
        uint64_t pc = (uint64_t)regs.pc;
#endif
        int matched_bp = -1;
        for (size_t i = 0; i < n_bps; i++) {
            if (bps[i].armed && bps[i].rt_addr == pc) {
                matched_bp = (int)i;
                break;
            }
        }
        if (matched_bp < 0) {
            ptrace(PTRACE_CONT, pid, 0, 0);
            continue;
        }

        if (hit_count > 0) bd_sb_putc(&sb, ',', 1);
        bd_sb_printf(&sb, 1, "{\"hit\":%u,\"vaddr\":\"0x%llx\",\"runtime_addr\":\"0x%llx\",\"regs\":{",
                     hit_count + 1u,
                     (unsigned long long)bps[matched_bp].vaddr,
                     (unsigned long long)pc);
#if defined(__x86_64__)
        bd_sb_printf(&sb, 1,
            "\"rip\":\"0x%llx\",\"rsp\":\"0x%llx\",\"rbp\":\"0x%llx\","
            "\"rax\":\"0x%llx\",\"rbx\":\"0x%llx\",\"rcx\":\"0x%llx\",\"rdx\":\"0x%llx\","
            "\"rsi\":\"0x%llx\",\"rdi\":\"0x%llx\",\"r8\":\"0x%llx\",\"r9\":\"0x%llx\","
            "\"r10\":\"0x%llx\",\"r11\":\"0x%llx\",\"r12\":\"0x%llx\",\"r13\":\"0x%llx\","
            "\"r14\":\"0x%llx\",\"r15\":\"0x%llx\",\"eflags\":\"0x%llx\"}",
            (unsigned long long)pc, (unsigned long long)regs.rsp, (unsigned long long)regs.rbp,
            (unsigned long long)regs.rax, (unsigned long long)regs.rbx, (unsigned long long)regs.rcx, (unsigned long long)regs.rdx,
            (unsigned long long)regs.rsi, (unsigned long long)regs.rdi, (unsigned long long)regs.r8, (unsigned long long)regs.r9,
            (unsigned long long)regs.r10, (unsigned long long)regs.r11, (unsigned long long)regs.r12, (unsigned long long)regs.r13,
            (unsigned long long)regs.r14, (unsigned long long)regs.r15, (unsigned long long)regs.eflags);
        uint64_t default_mem_addr = (uint64_t)regs.rsp;
#elif defined(__aarch64__)
        bd_sb_printf(&sb, 1,
            "\"pc\":\"0x%llx\",\"sp\":\"0x%llx\",\"x0\":\"0x%llx\",\"x1\":\"0x%llx\","
            "\"x2\":\"0x%llx\",\"x3\":\"0x%llx\",\"x4\":\"0x%llx\",\"x5\":\"0x%llx\","
            "\"x6\":\"0x%llx\",\"x7\":\"0x%llx\",\"x29\":\"0x%llx\",\"x30\":\"0x%llx\",\"pstate\":\"0x%llx\"}",
            (unsigned long long)pc, (unsigned long long)regs.sp,
            (unsigned long long)regs.regs[0], (unsigned long long)regs.regs[1],
            (unsigned long long)regs.regs[2], (unsigned long long)regs.regs[3],
            (unsigned long long)regs.regs[4], (unsigned long long)regs.regs[5],
            (unsigned long long)regs.regs[6], (unsigned long long)regs.regs[7],
            (unsigned long long)regs.regs[29], (unsigned long long)regs.regs[30],
            (unsigned long long)regs.pstate);
        uint64_t default_mem_addr = (uint64_t)regs.sp;
#endif

        if (read_mem_len > 0) {
            uint64_t maddr = read_mem_addr ? (is_pie && read_mem_addr < 0x100000000ull ? load_base + read_mem_addr : read_mem_addr) : default_mem_addr;
            uint8_t mbuf[256];
            if (ptrace_read_bytes(pid, maddr, mbuf, read_mem_len) == 0) {
                bd_sb_printf(&sb, 1, ",\"memory\":{\"addr\":\"0x%llx\",\"len\":%u,\"hex\":\"",
                             (unsigned long long)maddr, read_mem_len);
                for (uint32_t mi = 0; mi < read_mem_len; mi++) {
                    bd_sb_printf(&sb, 1, "%02x", mbuf[mi]);
                }
                bd_sb_puts(&sb, "\"}", 1);
            }
        }
        bd_sb_putc(&sb, '}', 1);
        hit_count++;

        // Restore original instruction, rewind PC on x86-64, single-step, re-arm if more hits wanted
        ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)bps[matched_bp].rt_addr, (void *)(uintptr_t)bps[matched_bp].orig_word);
#if defined(__x86_64__)
        regs.rip = pc;
        ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov);
#endif
        if (hit_count < max_hits) {
            ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
            pid_t sw = waitpid(pid, &status, 0);
            if (sw != pid) {
                exited = 1;
                break;
            }
            if (WIFEXITED(status)) {
                exited = 1;
                exit_code = WEXITSTATUS(status);
                break;
            }
            if (WIFSIGNALED(status)) {
                exited = 1;
                exit_code = 128 + WTERMSIG(status);
                break;
            }
            if (!WIFSTOPPED(status)) break;
#if defined(__x86_64__)
            long patched = (bps[matched_bp].orig_word & ~0xffl) | 0xccl;
#elif defined(__aarch64__)
            long patched = (bps[matched_bp].orig_word & ~0xffffffffl) | 0xd4200000l;
#endif
            ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)bps[matched_bp].rt_addr, (void *)(uintptr_t)patched);
            ptrace(PTRACE_CONT, pid, 0, 0);
        }
    }

    if (!exited) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }

    bd_sb_printf(&sb, 1, "],\"hit_count\":%u,\"exited\":%s,\"exit_code\":%d,\"timed_out\":%s,\"elapsed_ms\":%llu,\"limitations\":[\"Read-only local ptrace snapshot (PR_SET_NO_NEW_PRIVS, wall-clock timeout); tracee terminated cleanly after max_hits.\"]}",
                 hit_count, exited ? "true" : "false", exit_code, timed_out ? "true" : "false",
                 (unsigned long long)(mono_ms() - t0));

    int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
    bd_sb_free(&sb);
    return rc;
#else
    (void)args_nul; (void)args_nul_len; (void)bp_vaddrs; (void)n_bps;
    (void)is_pie; (void)read_mem_addr; (void)read_mem_len; (void)max_hits; (void)timeout_ms;
    bd_strbuf sb;
    bd_sb_init(&sb);
    bd_sb_puts(&sb, "{\"ok\":false,\"error\":\"ptrace dynamic tracing is supported on Linux x86-64/AArch64\"}", 1);
    int32_t rc = copy_sb_out(&sb, out_buf, out_cap, out_len);
    bd_sb_free(&sb);
    return rc;
#endif
}
