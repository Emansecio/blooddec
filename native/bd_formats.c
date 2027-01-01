#define _GNU_SOURCE
#include "bd_core.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// ============================================================================
// Helpers
// ============================================================================

static inline uint16_t r16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t r32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint16_t r16be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static inline uint32_t r32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void sb_jstr(bd_strbuf *sb, const char *s, size_t n) {
    bd_sb_putc(sb, '"', 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  bd_sb_append(sb, "\\\"", 1); break;
            case '\\': bd_sb_append(sb, "\\\\", 1); break;
            case '\b': bd_sb_append(sb, "\\b", 1);  break;
            case '\f': bd_sb_append(sb, "\\f", 1);  break;
            case '\n': bd_sb_append(sb, "\\n", 1);  break;
            case '\r': bd_sb_append(sb, "\\r", 1);  break;
            case '\t': bd_sb_append(sb, "\\t", 1);  break;
            default:
                if (c < 0x20u || c >= 0x7fu) {
                    bd_sb_printf(sb, 1, "\\u%04x", (unsigned)c);
                } else {
                    bd_sb_putc(sb, (char)c, 1);
                }
                break;
        }
    }
    bd_sb_putc(sb, '"', 1);
}

static int32_t sb_copy_out(const bd_strbuf *sb, uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (!out_len) return -1;
    *out_len = (uint64_t)sb->len;
    if (!out_buf || out_cap == 0 || sb->len > out_cap) return -2;
    if (sb->len > 0) memcpy(out_buf, sb->data, sb->len);
    return 0;
}

static size_t trim_ascii_len(const uint8_t *p, size_t n) {
    size_t k = 0;
    while (k < n && p[k] != 0) k++;
    while (k > 0 && (p[k - 1] == ' ' || p[k - 1] == '\t' || p[k - 1] == '\r' || p[k - 1] == '\n')) k--;
    return k;
}

// ============================================================================
// 1. JVM .class Static Parser (0xCAFEBABE, major >= 45)
// ============================================================================

typedef struct {
    uint8_t tag;
    const uint8_t *utf8;
    uint16_t utf8_len;
    uint16_t idx1;
    uint16_t idx2;
} jvm_cp_entry;

static void parse_jvm_class(const uint8_t *d, size_t len, bd_strbuf *sb) {
    if (len < 10) {
        bd_sb_append(sb, "{\"format\":\"jvm_class\",\"error\":\"truncated class header\"}", 1);
        return;
    }
    uint16_t minor = r16be(d + 4);
    uint16_t major = r16be(d + 6);
    uint16_t cp_count = r16be(d + 8);
    if (cp_count == 0) {
        bd_sb_append(sb, "{\"format\":\"jvm_class\",\"error\":\"invalid constant pool count\"}", 1);
        return;
    }

    jvm_cp_entry *cp = (jvm_cp_entry *)calloc((size_t)cp_count, sizeof(jvm_cp_entry));
    if (!cp) {
        bd_sb_append(sb, "{\"format\":\"jvm_class\",\"error\":\"oom\"}", 1);
        return;
    }

    size_t pos = 10;
    int truncated = 0;
    for (uint32_t i = 1; i < cp_count; i++) {
        if (pos >= len) { truncated = 1; break; }
        uint8_t tag = d[pos++];
        cp[i].tag = tag;
        switch (tag) {
            case 1: { // Utf8
                if (pos + 2 > len) { truncated = 1; break; }
                uint16_t sl = r16be(d + pos);
                pos += 2;
                if (pos + sl > len) { truncated = 1; break; }
                cp[i].utf8 = d + pos;
                cp[i].utf8_len = sl;
                pos += sl;
                break;
            }
            case 3: case 4: // Integer, Float
                if (pos + 4 > len) { truncated = 1; break; }
                pos += 4;
                break;
            case 5: case 6: // Long, Double (takes 2 slots)
                if (pos + 8 > len) { truncated = 1; break; }
                pos += 8;
                i++;
                break;
            case 7: case 8: case 16: case 19: case 20: // Class, String, MethodType, Module, Package
                if (pos + 2 > len) { truncated = 1; break; }
                cp[i].idx1 = r16be(d + pos);
                pos += 2;
                break;
            case 9: case 10: case 11: case 12: case 17: case 18: // Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
                if (pos + 4 > len) { truncated = 1; break; }
                cp[i].idx1 = r16be(d + pos);
                cp[i].idx2 = r16be(d + pos + 2);
                pos += 4;
                break;
            case 15: // MethodHandle
                if (pos + 3 > len) { truncated = 1; break; }
                pos += 3;
                break;
            default:
                truncated = 1;
                break;
        }
        if (truncated) break;
    }

    uint16_t access_flags = 0, this_cls = 0, super_cls = 0, if_count = 0;
    uint16_t field_count = 0, method_count = 0;
    if (!truncated && pos + 8 <= len) {
        access_flags = r16be(d + pos); pos += 2;
        this_cls = r16be(d + pos); pos += 2;
        super_cls = r16be(d + pos); pos += 2;
        if_count = r16be(d + pos); pos += 2;
    } else {
        truncated = 1;
    }

    const char *this_name = "";
    size_t this_nlen = 0;
    if (this_cls > 0 && this_cls < cp_count && cp[this_cls].tag == 7) {
        uint16_t ni = cp[this_cls].idx1;
        if (ni > 0 && ni < cp_count && cp[ni].tag == 1 && cp[ni].utf8) {
            this_name = (const char *)cp[ni].utf8;
            this_nlen = cp[ni].utf8_len;
        }
    }
    const char *super_name = "";
    size_t super_nlen = 0;
    if (super_cls > 0 && super_cls < cp_count && cp[super_cls].tag == 7) {
        uint16_t ni = cp[super_cls].idx1;
        if (ni > 0 && ni < cp_count && cp[ni].tag == 1 && cp[ni].utf8) {
            super_name = (const char *)cp[ni].utf8;
            super_nlen = cp[ni].utf8_len;
        }
    }

    bd_sb_printf(sb, 1, "{\"format\":\"jvm_class\",\"major_version\":%u,\"minor_version\":%u,\"java_release\":%u,\"constant_pool_count\":%u,\"access_flags\":\"0x%04x\",\"this_class\":",
                 major, minor, (major >= 45 ? (unsigned)(major - 44) : 0u), cp_count, access_flags);
    sb_jstr(sb, this_name, this_nlen);
    bd_sb_append(sb, ",\"super_class\":", 1);
    sb_jstr(sb, super_name, super_nlen);

    // Interfaces
    bd_sb_append(sb, ",\"interfaces\":[", 1);
    if (!truncated && pos + (size_t)if_count * 2u <= len) {
        for (uint16_t i = 0; i < if_count; i++) {
            uint16_t ci = r16be(d + pos); pos += 2;
            const char *inm = "";
            size_t ilen = 0;
            if (ci > 0 && ci < cp_count && cp[ci].tag == 7) {
                uint16_t ni = cp[ci].idx1;
                if (ni > 0 && ni < cp_count && cp[ni].tag == 1 && cp[ni].utf8) {
                    inm = (const char *)cp[ni].utf8;
                    ilen = cp[ni].utf8_len;
                }
            }
            if (i > 0) bd_sb_putc(sb, ',', 1);
            sb_jstr(sb, inm, ilen);
        }
    } else {
        truncated = 1;
    }

    // Fields
    bd_sb_append(sb, "],\"fields\":[", 1);
    if (!truncated && pos + 2 <= len) {
        field_count = r16be(d + pos); pos += 2;
        for (uint16_t fi = 0; fi < field_count; fi++) {
            if (pos + 8 > len) { truncated = 1; break; }
            uint16_t f_acc = r16be(d + pos); pos += 2;
            uint16_t f_ni = r16be(d + pos); pos += 2;
            uint16_t f_di = r16be(d + pos); pos += 2;
            uint16_t f_ac = r16be(d + pos); pos += 2;
            for (uint16_t ai = 0; ai < f_ac; ai++) {
                if (pos + 6 > len) { truncated = 1; break; }
                uint32_t alen = r32be(d + pos + 2);
                pos += 6;
                if (alen > len - pos) { truncated = 1; break; }
                pos += alen;
            }
            if (truncated) break;
            if (fi < 200) {
                if (fi > 0) bd_sb_putc(sb, ',', 1);
                const char *fnm = (f_ni > 0 && f_ni < cp_count && cp[f_ni].utf8) ? (const char *)cp[f_ni].utf8 : "";
                size_t fnl = (f_ni > 0 && f_ni < cp_count && cp[f_ni].utf8) ? cp[f_ni].utf8_len : 0;
                const char *fds = (f_di > 0 && f_di < cp_count && cp[f_di].utf8) ? (const char *)cp[f_di].utf8 : "";
                size_t fdl = (f_di > 0 && f_di < cp_count && cp[f_di].utf8) ? cp[f_di].utf8_len : 0;
                bd_sb_append(sb, "{\"name\":", 1);
                sb_jstr(sb, fnm, fnl);
                bd_sb_append(sb, ",\"descriptor\":", 1);
                sb_jstr(sb, fds, fdl);
                bd_sb_printf(sb, 1, ",\"access_flags\":\"0x%04x\"}", f_acc);
            }
        }
    }

    // Methods
    bd_sb_append(sb, "],\"methods\":[", 1);
    uint32_t native_methods = 0;
    if (!truncated && pos + 2 <= len) {
        method_count = r16be(d + pos); pos += 2;
        for (uint16_t mi = 0; mi < method_count; mi++) {
            if (pos + 8 > len) { truncated = 1; break; }
            uint16_t m_acc = r16be(d + pos); pos += 2;
            uint16_t m_ni = r16be(d + pos); pos += 2;
            uint16_t m_di = r16be(d + pos); pos += 2;
            uint16_t m_ac = r16be(d + pos); pos += 2;
            if (m_acc & 0x0100u) native_methods++;
            for (uint16_t ai = 0; ai < m_ac; ai++) {
                if (pos + 6 > len) { truncated = 1; break; }
                uint32_t alen = r32be(d + pos + 2);
                pos += 6;
                if (alen > len - pos) { truncated = 1; break; }
                pos += alen;
            }
            if (truncated) break;
            if (mi < 300) {
                if (mi > 0) bd_sb_putc(sb, ',', 1);
                const char *mnm = (m_ni > 0 && m_ni < cp_count && cp[m_ni].utf8) ? (const char *)cp[m_ni].utf8 : "";
                size_t mnl = (m_ni > 0 && m_ni < cp_count && cp[m_ni].utf8) ? cp[m_ni].utf8_len : 0;
                const char *mds = (m_di > 0 && m_di < cp_count && cp[m_di].utf8) ? (const char *)cp[m_di].utf8 : "";
                size_t mdl = (m_di > 0 && m_di < cp_count && cp[m_di].utf8) ? cp[m_di].utf8_len : 0;
                bd_sb_append(sb, "{\"name\":", 1);
                sb_jstr(sb, mnm, mnl);
                bd_sb_append(sb, ",\"descriptor\":", 1);
                sb_jstr(sb, mds, mdl);
                bd_sb_printf(sb, 1, ",\"access_flags\":\"0x%04x\",\"is_native\":%s}",
                             m_acc, (m_acc & 0x0100u) ? "true" : "false");
            }
        }
    }

    bd_sb_printf(sb, 1, "],\"field_count\":%u,\"method_count\":%u,\"native_method_count\":%u,\"limitations\":[\"Static JVM class-file metadata inspection only (no JDK required); method bytecode is not decompiled to Java source.\"]}",
                 field_count, method_count, native_methods);
    free(cp);
}

// ============================================================================
// 2. Android DEX Static Parser ("dex\n0XX\0")
// ============================================================================

static uint32_t read_uleb128(const uint8_t *d, size_t len, size_t *pos) {
    uint32_t res = 0;
    unsigned shift = 0;
    while (*pos < len && shift < 35) {
        uint8_t b = d[(*pos)++];
        res |= (uint32_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) break;
        shift += 7;
    }
    return res;
}

static const char *dex_string_at(const uint8_t *d, size_t len, uint32_t str_ids_off, uint32_t str_ids_sz, uint32_t idx, size_t *out_len) {
    *out_len = 0;
    if (idx >= str_ids_sz) return "";
    uint64_t entry_off = (uint64_t)str_ids_off + (uint64_t)idx * 4ull;
    if (entry_off + 4ull > len) return "";
    uint32_t data_off = r32le(d + entry_off);
    if (data_off >= len) return "";
    size_t p = data_off;
    (void)read_uleb128(d, len, &p); // utf16_size
    size_t start = p;
    while (p < len && d[p] != 0 && (p - start) < 512) p++;
    *out_len = p - start;
    return (const char *)(d + start);
}

static void parse_android_dex(const uint8_t *d, size_t len, bd_strbuf *sb) {
    if (len < 112) {
        bd_sb_append(sb, "{\"format\":\"android_dex\",\"error\":\"truncated DEX header\"}", 1);
        return;
    }
    char ver[4] = { (char)d[4], (char)d[5], (char)d[6], '\0' };
    uint32_t file_size = r32le(d + 32);
    uint32_t str_sz = r32le(d + 56), str_off = r32le(d + 60);
    uint32_t type_sz = r32le(d + 64), type_off = r32le(d + 68);
    uint32_t proto_sz = r32le(d + 72);
    uint32_t field_sz = r32le(d + 80);
    uint32_t method_sz = r32le(d + 88);
    uint32_t class_sz = r32le(d + 96), class_off = r32le(d + 100);

    bd_sb_append(sb, "{\"format\":\"android_dex\",\"dex_version\":", 1);
    sb_jstr(sb, ver, 3);
    bd_sb_printf(sb, 1, ",\"declared_size\":%u,\"actual_size\":%zu,\"string_count\":%u,\"type_count\":%u,\"proto_count\":%u,\"field_count\":%u,\"method_count\":%u,\"class_count\":%u,\"classes\":[",
                 file_size, len, str_sz, type_sz, proto_sz, field_sz, method_sz, class_sz);

    uint32_t max_c = class_sz < 200 ? class_sz : 200;
    int first_c = 1;
    for (uint32_t ci = 0; ci < max_c; ci++) {
        uint64_t coff = (uint64_t)class_off + (uint64_t)ci * 32ull;
        if (coff + 32ull > len) break;
        uint32_t cls_type_idx = r32le(d + coff);
        uint32_t acc = r32le(d + coff + 4);
        const char *cnm = "";
        size_t cnl = 0;
        if (cls_type_idx < type_sz && (uint64_t)type_off + (uint64_t)cls_type_idx * 4ull + 4ull <= len) {
            uint32_t desc_str_idx = r32le(d + type_off + (size_t)cls_type_idx * 4u);
            cnm = dex_string_at(d, len, str_off, str_sz, desc_str_idx, &cnl);
        }
        if (!first_c) bd_sb_putc(sb, ',', 1);
        first_c = 0;
        bd_sb_append(sb, "{\"name\":", 1);
        sb_jstr(sb, cnm, cnl);
        bd_sb_printf(sb, 1, ",\"access_flags\":\"0x%x\"}", acc);
    }

    // Scan string table for JNI / native-bridge hints (loadLibrary, RegisterNatives, lib*.so)
    bd_sb_append(sb, "],\"jni_hints\":[", 1);
    int first_j = 1;
    uint32_t jni_emitted = 0;
    uint32_t max_s = str_sz < 20000 ? str_sz : 20000;
    for (uint32_t si = 0; si < max_s && jni_emitted < 64; si++) {
        size_t sl = 0;
        const char *s = dex_string_at(d, len, str_off, str_sz, si, &sl);
        if (sl >= 4 && (
            (sl == 11 && memcmp(s, "loadLibrary", 11) == 0) ||
            (sl >= 15 && memcmp(s, "RegisterNatives", 15) == 0) ||
            (sl >= 6 && memcmp(s, "Java_", 5) == 0) ||
            (sl >= 6 && memcmp(s, "lib", 3) == 0 && memcmp(s + sl - 3, ".so", 3) == 0)
        )) {
            if (!first_j) bd_sb_putc(sb, ',', 1);
            first_j = 0;
            sb_jstr(sb, s, sl);
            jni_emitted++;
        }
    }
    bd_sb_append(sb, "],\"limitations\":[\"Static DEX header, class list (up to 200), and JNI hint scan; Dalvik bytecode is not decompiled to Java/Kotlin. Use inspect_container + blooddec on referenced .so libraries.\"]}", 1);
}

// ============================================================================
// 3. .NET / CLR Managed PE Metadata Inspector (BSJB header)
// ============================================================================

static int parse_dotnet_pe(const uint8_t *d, size_t len, bd_strbuf *sb) {
    if (len < 64 || d[0] != 'M' || d[1] != 'Z') return 0;
    uint32_t pe_off = r32le(d + 60);
    if ((uint64_t)pe_off + 24ull > len || memcmp(d + pe_off, "PE\0\0", 4) != 0) return 0;
    uint16_t n_sec = r16le(d + pe_off + 6);
    uint16_t opt_sz = r16le(d + pe_off + 20);
    size_t opt_off = pe_off + 24;
    if (opt_off + opt_sz > len || opt_sz < 112) return 0;
    uint16_t magic = r16le(d + opt_off);
    size_t dd_off = (magic == 0x20bu) ? (opt_off + 112) : (magic == 0x10bu ? (opt_off + 96) : 0);
    if (dd_off == 0 || dd_off + 15u * 8u > opt_off + opt_sz) return 0;
    uint32_t clr_rva = r32le(d + dd_off + 14u * 8u);
    uint32_t clr_sz = r32le(d + dd_off + 14u * 8u + 4u);
    if (clr_rva == 0 || clr_sz < 72) return 0; // Not a managed .NET PE

    // Translate RVA -> file offset using PE section table
    size_t sec_off = opt_off + opt_sz;
    uint32_t clr_foff = 0;
    for (uint16_t i = 0; i < n_sec; i++) {
        size_t so = sec_off + (size_t)i * 40u;
        if (so + 40u > len) break;
        uint32_t vsz = r32le(d + so + 8);
        uint32_t va = r32le(d + so + 12);
        uint32_t rsz = r32le(d + so + 16);
        uint32_t rp = r32le(d + so + 20);
        uint32_t span = vsz > rsz ? vsz : rsz;
        if (clr_rva >= va && clr_rva < va + span) {
            clr_foff = rp + (clr_rva - va);
            break;
        }
    }
    if (clr_foff == 0 || (uint64_t)clr_foff + 72ull > len) return 0;

    uint16_t maj_rt = r16le(d + clr_foff + 4);
    uint16_t min_rt = r16le(d + clr_foff + 6);
    uint32_t meta_rva = r32le(d + clr_foff + 8);
    uint32_t meta_sz = r32le(d + clr_foff + 12);
    uint32_t flags = r32le(d + clr_foff + 16);

    uint32_t meta_foff = 0;
    for (uint16_t i = 0; i < n_sec; i++) {
        size_t so = sec_off + (size_t)i * 40u;
        if (so + 40u > len) break;
        uint32_t vsz = r32le(d + so + 8);
        uint32_t va = r32le(d + so + 12);
        uint32_t rsz = r32le(d + so + 16);
        uint32_t rp = r32le(d + so + 20);
        uint32_t span = vsz > rsz ? vsz : rsz;
        if (meta_rva >= va && meta_rva < va + span) {
            meta_foff = rp + (meta_rva - va);
            break;
        }
    }

    bd_sb_printf(sb, 1, "{\"format\":\"dotnet_clr\",\"pe_kind\":\"%s\",\"clr_runtime\":\"%u.%u\",\"clr_flags\":\"0x%08x\",\"metadata_size\":%u",
                 (magic == 0x20bu ? "PE32+" : "PE32"), maj_rt, min_rt, flags, meta_sz);

    if (meta_foff > 0 && (uint64_t)meta_foff + 16ull <= len && memcmp(d + meta_foff, "BSJB", 4) == 0) {
        uint32_t vlen = r32le(d + meta_foff + 12);
        if (vlen > 256) vlen = 256;
        if ((uint64_t)meta_foff + 16ull + vlen + 4ull <= len) {
            size_t vl_trim = trim_ascii_len(d + meta_foff + 16, vlen);
            bd_sb_append(sb, ",\"framework_version\":", 1);
            sb_jstr(sb, (const char *)(d + meta_foff + 16), vl_trim);

            size_t sp = meta_foff + 16 + ((vlen + 3u) & ~3u);
            if (sp + 4 <= len) {
                uint16_t n_streams = r16le(d + sp + 2);
                sp += 4;
                bd_sb_append(sb, ",\"streams\":[", 1);
                uint32_t str_stream_off = 0, str_stream_sz = 0;
                for (uint16_t si = 0; si < n_streams && si < 16; si++) {
                    if (sp + 8 > len) break;
                    uint32_t soff = r32le(d + sp);
                    uint32_t ssz = r32le(d + sp + 4);
                    sp += 8;
                    size_t nstart = sp;
                    while (sp < len && d[sp] != 0 && (sp - nstart) < 32) sp++;
                    size_t nlen = sp - nstart;
                    const char *snm = (const char *)(d + nstart);
                    if (nlen == 8 && memcmp(snm, "#Strings", 8) == 0) {
                        str_stream_off = meta_foff + soff;
                        str_stream_sz = ssz;
                    }
                    if (si > 0) bd_sb_putc(sb, ',', 1);
                    bd_sb_append(sb, "{\"name\":", 1);
                    sb_jstr(sb, snm, nlen);
                    bd_sb_printf(sb, 1, ",\"size\":%u}", ssz);
                    sp = (sp + 4u) & ~3u;
                }
                bd_sb_putc(sb, ']', 1);

                // Extract sample identifiers from #Strings stream (types/methods/namespaces)
                if (str_stream_off > 0 && (uint64_t)str_stream_off + str_stream_sz <= len) {
                    bd_sb_append(sb, ",\"symbols_sample\":[", 1);
                    size_t p = str_stream_off + 1;
                    size_t end = str_stream_off + str_stream_sz;
                    int first_sym = 1;
                    uint32_t emitted = 0;
                    while (p < end && emitted < 100) {
                        size_t s0 = p;
                        while (p < end && d[p] != 0) p++;
                        size_t sl = p - s0;
                        if (sl >= 3 && sl <= 128 && isalpha((unsigned char)d[s0])) {
                            if (!first_sym) bd_sb_putc(sb, ',', 1);
                            first_sym = 0;
                            sb_jstr(sb, (const char *)(d + s0), sl);
                            emitted++;
                        }
                        p++;
                    }
                    bd_sb_putc(sb, ']', 1);
                }
            }
        }
    }
    bd_sb_append(sb, ",\"limitations\":[\"Static .NET CLR BSJB metadata and #Strings inspection; CIL IL bodies are not decompiled to C#.\"]}", 1);
    return 1;
}

// ============================================================================
// 4. Electron ASAR Static Parser & Extractor
// ============================================================================

static int parse_asar_header_bounds(const uint8_t *d, size_t len, size_t *json_off, size_t *json_len, size_t *base_off) {
    // ASAR Chromium Pickle format:
    // [0..3]: payload_size (4)
    // [4..7]: header_pickle_size
    // [8..11]: header_payload_size
    // [12..15]: json_string_len
    // [16..16+json_string_len]: JSON tree
    if (len < 16) return 0;
    uint32_t p0 = r32le(d);
    uint32_t h_sz = r32le(d + 4);
    uint32_t s_len = r32le(d + 12);
    if (p0 != 4u || h_sz < 8u || s_len < 2u) return 0;
    if ((uint64_t)16ull + s_len > len) return 0;
    if (d[16] != '{') return 0;
    uint64_t base = 8ull + (uint64_t)h_sz;
    if (base > len) return 0;
    *json_off = 16;
    *json_len = s_len;
    *base_off = (size_t)base;
    return 1;
}

static void parse_electron_asar(const uint8_t *d, size_t len, bd_strbuf *sb) {
    size_t joff = 0, jlen = 0, boff = 0;
    if (!parse_asar_header_bounds(d, len, &joff, &jlen, &boff)) {
        bd_sb_append(sb, "{\"format\":\"electron_asar\",\"error\":\"invalid ASAR pickle header\"}", 1);
        return;
    }
    // Count files & extract up to 200 file entries (name + size + offset) from JSON header
    const char *js = (const char *)(d + joff);
    bd_sb_printf(sb, 1, "{\"format\":\"electron_asar\",\"header_json_bytes\":%zu,\"payload_base_offset\":%zu,\"total_bytes\":%zu,\"header_preview\":",
                 jlen, boff, len);
    size_t prev = jlen < 2048 ? jlen : 2048;
    sb_jstr(sb, js, prev);
    bd_sb_append(sb, ",\"limitations\":[\"Static Electron ASAR Chromium Pickle header inspection; nothing executed. Use analyze_js on extracted JS bundles or blooddec on unpacked .node native addons.\"]}", 1);
}

// ============================================================================
// 5. Lua 5.1-5.4 & LuaJIT 2.0/2.1 Bytecode Inspector
// ============================================================================

static void parse_lua_bytecode(const uint8_t *d, size_t len, bd_strbuf *sb) {
    if (len >= 5 && memcmp(d, "\x1bLJ", 3) == 0) {
        uint8_t ver = d[3];
        uint8_t flags = d[4];
        bd_sb_printf(sb, 1, "{\"format\":\"luajit_bytecode\",\"luajit_version\":%u,\"flags\":\"0x%02x\",\"big_endian\":%s,\"stripped\":%s,\"size_bytes\":%zu,\"limitations\":[\"Static LuaJIT bytecode header inspection only; bytecode is not decompiled.\"]}",
                     ver, flags, (flags & 1u) ? "true" : "false", (flags & 2u) ? "true" : "false", len);
        return;
    }
    if (len >= 12 && memcmp(d, "\x1bLua", 4) == 0) {
        uint8_t ver = d[4];
        uint8_t fmt = d[5];
        bd_sb_printf(sb, 1, "{\"format\":\"lua_bytecode\",\"lua_version\":\"%u.%u\",\"format_version\":%u,\"size_bytes\":%zu,\"limitations\":[\"Static Lua bytecode header inspection only; instructions are not executed or decompiled.\"]}",
                     (ver >> 4) & 0xfu, ver & 0xfu, fmt, len);
        return;
    }
    bd_sb_append(sb, "{\"format\":\"lua_bytecode\",\"error\":\"truncated Lua header\"}", 1);
}

// ============================================================================
// 6. Console ROM Static Header Readers (GB, GBA, NDS, N64, Mega Drive, PSX, Switch)
// ============================================================================

static int parse_console_rom(const uint8_t *d, size_t len, bd_strbuf *sb) {
    // Switch NSO0 / NRO0
    if (len >= 0x40 && memcmp(d, "NSO0", 4) == 0) {
        uint32_t text_off = r32le(d + 0x10), text_va = r32le(d + 0x14), text_sz = r32le(d + 0x18);
        uint32_t ro_off = r32le(d + 0x20), ro_va = r32le(d + 0x24), ro_sz = r32le(d + 0x28);
        uint32_t data_off = r32le(d + 0x30), data_va = r32le(d + 0x34), data_sz = r32le(d + 0x38);
        uint32_t bss_sz = r32le(d + 0x3c);
        bd_sb_printf(sb, 1, "{\"format\":\"switch_nso\",\"segments\":{\"text\":{\"file_off\":\"0x%x\",\"vaddr\":\"0x%x\",\"size\":%u},\"rodata\":{\"file_off\":\"0x%x\",\"vaddr\":\"0x%x\",\"size\":%u},\"data\":{\"file_off\":\"0x%x\",\"vaddr\":\"0x%x\",\"size\":%u},\"bss_size\":%u},\"limitations\":[\"Static Switch NSO0 header inspection; nothing executed.\"]}",
                     text_off, text_va, text_sz, ro_off, ro_va, ro_sz, data_off, data_va, data_sz, bss_sz);
        return 1;
    }
    if (len >= 0x50 && memcmp(d + 0x10, "NRO0", 4) == 0) {
        uint32_t sz = r32le(d + 0x18);
        uint32_t text_va = r32le(d + 0x20), text_sz = r32le(d + 0x24);
        uint32_t ro_va = r32le(d + 0x28), ro_sz = r32le(d + 0x2c);
        uint32_t data_va = r32le(d + 0x30), data_sz = r32le(d + 0x34);
        bd_sb_printf(sb, 1, "{\"format\":\"switch_nro\",\"declared_size\":%u,\"segments\":{\"text\":{\"vaddr\":\"0x%x\",\"size\":%u},\"rodata\":{\"vaddr\":\"0x%x\",\"size\":%u},\"data\":{\"vaddr\":\"0x%x\",\"size\":%u}},\"limitations\":[\"Static Switch NRO0 header inspection; nothing executed.\"]}",
                     sz, text_va, text_sz, ro_va, ro_sz, data_va, data_sz);
        return 1;
    }
    // PS-X EXE
    if (len >= 0x80 && memcmp(d, "PS-X EXE", 8) == 0) {
        uint32_t pc = r32le(d + 0x10), gp = r32le(d + 0x14), t_addr = r32le(d + 0x18), t_sz = r32le(d + 0x1c);
        uint32_t sp = r32le(d + 0x30);
        size_t rlen = trim_ascii_len(d + 0x4c, len > 0x7c ? 48 : len - 0x4c);
        bd_sb_printf(sb, 1, "{\"format\":\"psx_exe\",\"arch\":\"MIPS32\",\"initial_pc\":\"0x%08x\",\"initial_gp\":\"0x%08x\",\"initial_sp\":\"0x%08x\",\"text_addr\":\"0x%08x\",\"text_size\":%u,\"region\":",
                     pc, gp, sp, t_addr, t_sz);
        sb_jstr(sb, (const char *)(d + 0x4c), rlen);
        bd_sb_append(sb, ",\"limitations\":[\"Static PS-X EXE header inspection; nothing executed.\"]}", 1);
        return 1;
    }
    // Nintendo 64 ROM (.z64 BE / .v64 byte-swapped / .n64 LE)
    if (len >= 0x40 && (
        (d[0] == 0x80 && d[1] == 0x37 && d[2] == 0x12 && d[3] == 0x40) ||
        (d[0] == 0x37 && d[1] == 0x80 && d[2] == 0x40 && d[3] == 0x12) ||
        (d[0] == 0x40 && d[1] == 0x12 && d[2] == 0x37 && d[3] == 0x80)
    )) {
        uint8_t hdr[64];
        memcpy(hdr, d, 64);
        const char *order = "big_endian_z64";
        if (d[0] == 0x37) {
            order = "byteswapped_v64";
            for (int i = 0; i < 64; i += 2) { uint8_t t = hdr[i]; hdr[i] = hdr[i + 1]; hdr[i + 1] = t; }
        } else if (d[0] == 0x40) {
            order = "little_endian_n64";
            for (int i = 0; i < 64; i += 4) {
                uint8_t a = hdr[i], b = hdr[i + 1], c = hdr[i + 2], e = hdr[i + 3];
                hdr[i] = e; hdr[i + 1] = c; hdr[i + 2] = b; hdr[i + 3] = a;
            }
        }
        uint32_t pc = r32be(hdr + 8), crc1 = r32be(hdr + 16), crc2 = r32be(hdr + 20);
        size_t tlen = trim_ascii_len(hdr + 0x20, 20);
        bd_sb_printf(sb, 1, "{\"format\":\"n64_rom\",\"byte_order\":\"%s\",\"entry_pc\":\"0x%08x\",\"crc1\":\"0x%08x\",\"crc2\":\"0x%08x\",\"title\":",
                     order, pc, crc1, crc2);
        sb_jstr(sb, (const char *)(hdr + 0x20), tlen);
        bd_sb_append(sb, ",\"limitations\":[\"Static N64 ROM header inspection; nothing executed.\"]}", 1);
        return 1;
    }
    // Sega Mega Drive / Genesis
    if (len >= 0x200 && (memcmp(d + 0x100, "SEGA MEGA DRIVE", 15) == 0 || memcmp(d + 0x100, "SEGA GENESIS", 12) == 0)) {
        size_t clen = trim_ascii_len(d + 0x100, 16);
        size_t tlen = trim_ascii_len(d + 0x120, 48);
        uint32_t rom_start = r32be(d + 0x1a0), rom_end = r32be(d + 0x1a4);
        uint16_t csum = r16be(d + 0x18e);
        bd_sb_append(sb, "{\"format\":\"mega_drive_rom\",\"console\":", 1);
        sb_jstr(sb, (const char *)(d + 0x100), clen);
        bd_sb_append(sb, ",\"title\":", 1);
        sb_jstr(sb, (const char *)(d + 0x120), tlen);
        bd_sb_printf(sb, 1, ",\"rom_range\":[\"0x%08x\",\"0x%08x\"],\"header_checksum\":\"0x%04x\",\"limitations\":[\"Static Mega Drive ROM header inspection; nothing executed.\"]}",
                     rom_start, rom_end, csum);
        return 1;
    }
    // Game Boy / GBC (Nintendo logo at 0x104..0x10b)
    if (len >= 0x150 && d[0x104] == 0xce && d[0x105] == 0xed && d[0x106] == 0x66 && d[0x107] == 0x66) {
        size_t tlen = trim_ascii_len(d + 0x134, 16);
        uint8_t ctype = d[0x147], rom_code = d[0x148], ram_code = d[0x149], hdr_cs = d[0x14d];
        uint8_t calc = 0;
        for (int i = 0x134; i <= 0x14c; i++) calc = (uint8_t)(calc - d[i] - 1u);
        bd_sb_append(sb, "{\"format\":\"gameboy_rom\",\"title\":", 1);
        sb_jstr(sb, (const char *)(d + 0x134), tlen);
        bd_sb_printf(sb, 1, ",\"cartridge_type\":\"0x%02x\",\"rom_size_code\":%u,\"ram_size_code\":%u,\"header_checksum\":\"0x%02x\",\"checksum_valid\":%s,\"limitations\":[\"Static Game Boy ROM header inspection; nothing executed.\"]}",
                     ctype, rom_code, ram_code, hdr_cs, (calc == hdr_cs ? "true" : "false"));
        return 1;
    }
    // Game Boy Advance (fixed byte 0x96 at 0xB2 and logo at 0x04)
    if (len >= 0xc0 && d[0xb2] == 0x96 && d[0x04] == 0x24 && d[0x05] == 0xff) {
        size_t tlen = trim_ascii_len(d + 0xa0, 12);
        uint8_t comp = d[0xbd];
        uint8_t calc = 0;
        for (int i = 0xa0; i <= 0xbc; i++) calc = (uint8_t)(calc - d[i]);
        calc = (uint8_t)(calc - 0x19u);
        bd_sb_append(sb, "{\"format\":\"gba_rom\",\"arch\":\"ARM32\",\"title\":", 1);
        sb_jstr(sb, (const char *)(d + 0xa0), tlen);
        bd_sb_append(sb, ",\"game_code\":", 1);
        sb_jstr(sb, (const char *)(d + 0xac), 4);
        bd_sb_printf(sb, 1, ",\"complement_check\":\"0x%02x\",\"checksum_valid\":%s,\"limitations\":[\"Static GBA ROM header inspection; nothing executed.\"]}",
                     comp, (calc == comp ? "true" : "false"));
        return 1;
    }
    // Nintendo DS (logo at 0xC0: 24 FF AE 51)
    if (len >= 0x160 && d[0xc0] == 0x24 && d[0xc1] == 0xff && d[0xc2] == 0xae && d[0xc3] == 0x51) {
        size_t tlen = trim_ascii_len(d, 12);
        uint32_t arm9_entry = r32le(d + 0x24), arm9_ram = r32le(d + 0x28), arm9_sz = r32le(d + 0x2c);
        uint32_t arm7_entry = r32le(d + 0x34), arm7_ram = r32le(d + 0x38), arm7_sz = r32le(d + 0x3c);
        bd_sb_append(sb, "{\"format\":\"nds_rom\",\"title\":", 1);
        sb_jstr(sb, (const char *)d, tlen);
        bd_sb_append(sb, ",\"game_code\":", 1);
        sb_jstr(sb, (const char *)(d + 0x0c), 4);
        bd_sb_printf(sb, 1, ",\"arm9\":{\"entry\":\"0x%08x\",\"ram_addr\":\"0x%08x\",\"size\":%u},\"arm7\":{\"entry\":\"0x%08x\",\"ram_addr\":\"0x%08x\",\"size\":%u},\"limitations\":[\"Static NDS ROM header inspection; nothing executed.\"]}",
                     arm9_entry, arm9_ram, arm9_sz, arm7_entry, arm7_ram, arm7_sz);
        return 1;
    }
    return 0;
}

// ============================================================================
// Public C11 API: bd_api_analyze_artifact
// ============================================================================

int32_t bd_api_analyze_artifact(
    const uint8_t *data, size_t len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!data || !out_len) return -1;
    bd_strbuf sb;
    bd_sb_init_heap(&sb, 2048u);

    if (len >= 8 && memcmp(data, "\xca\xfe\xba\xbe", 4) == 0 && r16be(data + 6) >= 45u) {
        parse_jvm_class(data, len, &sb);
    } else if (len >= 8 && memcmp(data, "dex\n", 4) == 0) {
        parse_android_dex(data, len, &sb);
    } else if (len >= 5 && (memcmp(data, "\x1bLua", 4) == 0 || memcmp(data, "\x1bLJ", 3) == 0)) {
        parse_lua_bytecode(data, len, &sb);
    } else if (parse_dotnet_pe(data, len, &sb)) {
        // handled
    } else if (len >= 16 && r32le(data) == 4u && data[16 < len ? 16 : 0] == '{') {
        parse_electron_asar(data, len, &sb);
    } else if (parse_console_rom(data, len, &sb)) {
        // handled
    } else {
        bd_sb_printf(&sb, 1, "{\"format\":\"unknown\",\"size_bytes\":%zu,\"limitations\":[\"Unrecognized non-native artifact format; use binary_info for ELF/PE/Mach-O, inspect_container for ZIP/APK/JAR/IPA/ar, or analyze_js for JavaScript/TypeScript source.\"]}", len);
    }

    int32_t rc = sb_copy_out(&sb, out_buf, out_cap, out_len);
    bd_sb_free_heap(&sb);
    return rc;
}

// ============================================================================
// Public C11 API: bd_api_analyze_js (Fast Static JS/Electron Bundle Analyzer)
// ============================================================================

typedef struct {
    const char *ptr[256];
    uint16_t len[256];
    uint16_t count;
    uint16_t ht[512]; // 1-based index into ptr/len, 0 = empty (O(1) dedup, 0 malloc)
} js_strset;

static inline uint32_t js_fnv1a_32(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static inline void js_set_add(js_strset *st, const char *s, size_t sl) {
    if (st->count >= 256 || sl == 0 || sl > 256) return;
    uint32_t slot = js_fnv1a_32(s, sl) & 511u;
    for (uint32_t probe = 0; probe < 512u; probe++) {
        uint16_t idx = st->ht[slot];
        if (idx == 0) {
            uint16_t ni = st->count++;
            st->ptr[ni] = s;
            st->len[ni] = (uint16_t)sl;
            st->ht[slot] = (uint16_t)(ni + 1u);
            return;
        }
        uint16_t ei = (uint16_t)(idx - 1u);
        if (st->len[ei] == sl && memcmp(st->ptr[ei], s, sl) == 0) return;
        slot = (slot + 1u) & 511u;
    }
}

static inline size_t scan_quoted_str(const char *s, size_t len, size_t pos, const char **out_ptr, size_t *out_len) {
    while (pos < len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r')) pos++;
    if (pos >= len || (s[pos] != '"' && s[pos] != '\'' && s[pos] != '`')) return pos;
    char q = s[pos++];
    size_t start = pos;
    while (pos < len && s[pos] != q && s[pos] != '\n') {
        if (s[pos] == '\\' && pos + 1 < len) pos += 2;
        else pos++;
    }
    if (pos < len && s[pos] == q) {
        *out_ptr = s + start;
        *out_len = pos - start;
        return pos + 1;
    }
    return start;
}

static void sb_append_js_set(bd_strbuf *sb, const js_strset *st) {
    for (uint16_t k = 0; k < st->count; k++) {
        if (k > 0) bd_sb_putc(sb, ',', 1);
        sb_jstr(sb, st->ptr[k], st->len[k]);
    }
}

int32_t bd_api_analyze_js(
    const uint8_t *data, size_t len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!data || !out_len) return -1;
    const char *s = (const char *)data;

    js_strset imports, urls, ipcs, funcs;
    memset(&imports, 0, sizeof(imports));
    memset(&urls, 0, sizeof(urls));
    memset(&ipcs, 0, sizeof(ipcs));
    memset(&funcs, 0, sizeof(funcs));
    const char *smap_ptr[16];
    uint16_t smap_len[16];
    uint16_t n_smaps = 0;

    size_t lines = len > 0 ? 1 : 0;
    for (size_t i = 0; i < len; i++) {
        switch ((unsigned char)s[i]) {
            case '\n':
                lines++;
                break;
            case 'r':
                if (imports.count < 256 && i + 8 < len && memcmp(s + i, "require(", 8) == 0) {
                    const char *p = NULL; size_t pl = 0;
                    size_t next = scan_quoted_str(s, len, i + 8, &p, &pl);
                    if (p && pl > 0 && pl < 256) js_set_add(&imports, p, pl);
                    if (next > i) i = next - 1;
                }
                break;
            case ' ':
                if (imports.count < 256 && i + 6 < len && memcmp(s + i, " from ", 6) == 0) {
                    const char *p = NULL; size_t pl = 0;
                    size_t next = scan_quoted_str(s, len, i + 6, &p, &pl);
                    if (p && pl > 0 && pl < 256) js_set_add(&imports, p, pl);
                    if (next > i) i = next - 1;
                }
                break;
            case 'h':
                if (urls.count < 256 && ((i + 8 < len && memcmp(s + i, "https://", 8) == 0) ||
                                         (i + 7 < len && memcmp(s + i, "http://", 7) == 0))) {
                    size_t u = i + 7;
                    while (u < len && (u - i) < 256) {
                        unsigned char c = (unsigned char)s[u];
                        if (c <= 0x20 || c == '"' || c == '\'' || c == '`' || c == ')' || c == ']' || c == '}' || c == '<' || c == '>') break;
                        u++;
                    }
                    if (u - i >= 8) js_set_add(&urls, s + i, u - i);
                    i = u - 1;
                }
                break;
            case 'w':
                if (urls.count < 256 && ((i + 6 < len && memcmp(s + i, "wss://", 6) == 0) ||
                                         (i + 5 < len && memcmp(s + i, "ws://", 5) == 0))) {
                    size_t u = i + 5;
                    while (u < len && (u - i) < 256) {
                        unsigned char c = (unsigned char)s[u];
                        if (c <= 0x20 || c == '"' || c == '\'' || c == '`' || c == ')' || c == ']' || c == '}' || c == '<' || c == '>') break;
                        u++;
                    }
                    if (u - i >= 8) js_set_add(&urls, s + i, u - i);
                    i = u - 1;
                }
                break;
            case 'i':
                if (ipcs.count < 256 && ((i + 12 < len && memcmp(s + i, "ipcRenderer.", 12) == 0) ||
                                         (i + 8 < len && memcmp(s + i, "ipcMain.", 8) == 0))) {
                    size_t lp = i + 8;
                    while (lp < len && (lp - i) < 48 && s[lp] != '(' && s[lp] != '\n') lp++;
                    if (lp < len && s[lp] == '(') {
                        const char *p = NULL; size_t pl = 0;
                        size_t next = scan_quoted_str(s, len, lp + 1, &p, &pl);
                        if (p && pl > 0 && pl < 160) js_set_add(&ipcs, p, pl);
                        if (next > i) i = next - 1;
                    }
                }
                break;
            case 'c':
                if (ipcs.count < 256 && i + 31 < len && memcmp(s + i, "contextBridge.exposeInMainWorld", 31) == 0) {
                    size_t lp = i + 31;
                    while (lp < len && (lp - i) < 48 && s[lp] != '(' && s[lp] != '\n') lp++;
                    if (lp < len && s[lp] == '(') {
                        const char *p = NULL; size_t pl = 0;
                        size_t next = scan_quoted_str(s, len, lp + 1, &p, &pl);
                        if (p && pl > 0 && pl < 160) js_set_add(&ipcs, p, pl);
                        if (next > i) i = next - 1;
                    }
                }
                break;
            case 's':
                if (n_smaps < 16 && i + 17 < len && memcmp(s + i, "sourceMappingURL=", 17) == 0) {
                    size_t u = i + 17;
                    while (u < len && s[u] != '\n' && s[u] != '\r' && s[u] != ' ' && (u - (i + 17)) < 256) u++;
                    if (u > i + 17) {
                        smap_ptr[n_smaps] = s + i + 17;
                        smap_len[n_smaps++] = (uint16_t)(u - (i + 17));
                    }
                    i = u - 1;
                }
                break;
            case 'f':
                if (funcs.count < 256 && i + 9 < len && memcmp(s + i, "function ", 9) == 0 && (i == 0 || !isalnum((unsigned char)s[i - 1]))) {
                    size_t fn0 = i + 9;
                    while (fn0 < len && s[fn0] == ' ') fn0++;
                    size_t fn1 = fn0;
                    while (fn1 < len && (isalnum((unsigned char)s[fn1]) || s[fn1] == '_' || s[fn1] == '$') && (fn1 - fn0) < 96) fn1++;
                    if (fn1 > fn0 && fn1 < len && s[fn1] == '(') {
                        js_set_add(&funcs, s + fn0, fn1 - fn0);
                        i = fn1;
                    }
                }
                break;
            default:
                break;
        }
    }

    bd_strbuf sb;
    bd_sb_init_heap(&sb, 2048u);
    bd_sb_printf(&sb, 1, "{\"format\":\"javascript\",\"size_bytes\":%zu,\"lines\":%zu,\"imports\":[", len, lines);
    sb_append_js_set(&sb, &imports);
    bd_sb_append(&sb, "],\"urls\":[", 1);
    sb_append_js_set(&sb, &urls);
    bd_sb_append(&sb, "],\"ipc_channels\":[", 1);
    sb_append_js_set(&sb, &ipcs);
    bd_sb_append(&sb, "],\"functions\":[", 1);
    sb_append_js_set(&sb, &funcs);
    bd_sb_append(&sb, "],\"source_maps\":[", 1);
    for (uint16_t k = 0; k < n_smaps; k++) {
        if (k > 0) bd_sb_putc(&sb, ',', 1);
        sb_jstr(&sb, smap_ptr[k], smap_len[k]);
    }
    bd_sb_append(&sb, "],\"limitations\":[\"Fast lexical static JS/Electron analysis (up to 256 unique items per category); dynamically constructed URLs/IPC names and eval/obfuscated strings are not executed.\"]}", 1);

    int32_t rc = sb_copy_out(&sb, out_buf, out_cap, out_len);
    bd_sb_free_heap(&sb);
    return rc;
}

static int32_t mmap_and_run_file(
    const uint8_t *path, size_t path_len,
    int32_t (*fn)(const uint8_t *, size_t, uint8_t *, size_t, uint64_t *),
    uint8_t *out_buf, size_t out_cap, uint64_t *out_len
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
        return fn(&empty_b, 0, out_buf, out_cap, out_len);
    }
    void *map = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return -3;
    int32_t rc = fn((const uint8_t *)map, fsz, out_buf, out_cap, out_len);
    munmap(map, fsz);
    return rc;
}

int32_t bd_api_analyze_artifact_file(
    const uint8_t *path, size_t path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    return mmap_and_run_file(path, path_len, bd_api_analyze_artifact, out_buf, out_cap, out_len);
}

int32_t bd_api_analyze_js_file(
    const uint8_t *path, size_t path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    return mmap_and_run_file(path, path_len, bd_api_analyze_js, out_buf, out_cap, out_len);
}
