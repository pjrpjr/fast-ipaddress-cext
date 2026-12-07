/* =========================================================================
 * fast-ipaddress-cext v1.3.0: Zero-Copy C99 IPv6 Core & IPv6PrefixTable LPM
 *
 * Included into omega_cext.c for single-TU -O3 inlining and zero extra ABI
 * symbols. Provides:
 *   - IPv6Address  (32-byte PyObject, zero __dict__, version-adaptive stdlib parity)
 *   - IPv6Network  (strict/non-strict CIDR, containment, subnet/supernet/overlaps)
 *   - IPv6PrefixTable (DIR-16 L1 + per-top16 112-bit length bitmask + flat
 *                      open-addressed hash tables per active prefix length)
 *   - is_ipv6_address(s)
 * ========================================================================= */

typedef struct {
    uint64_t hi;
    uint64_t lo;
} U128;

typedef struct {
    U128 net;
    U128 mask;
} CIDR6Rule;

static uint64_t g_v6_mask_hi[129];
static uint64_t g_v6_mask_lo[129];

static CIDR6Rule g_v6_priv_nets[32];
static int g_v6_n_priv_nets = 0;
static CIDR6Rule g_v6_priv_exc[16];
static int g_v6_n_priv_exc = 0;
static CIDR6Rule g_v6_res_nets[32];
static int g_v6_n_res_nets = 0;
static CIDR6Rule g_v6_linklocal = {{0xFE80000000000000ULL, 0ULL}, {0xFFC0000000000000ULL, 0ULL}};
static CIDR6Rule g_v6_sitelocal = {{0xFEC0000000000000ULL, 0ULL}, {0xFFC0000000000000ULL, 0ULL}};
static CIDR6Rule g_v6_multicast = {{0xFF00000000000000ULL, 0ULL}, {0xFF00000000000000ULL, 0ULL}};

static int g_v6_fmt_ipv4_mapped = 0;
static int g_v6_v4mapped_priv_delegates = 0;
static int g_v6_v4mapped_glob_delegates = 0;
static int g_v6_v4mapped_prop_delegates = 0;
static int g_v6_addr_hash_is_tuple = 1;
static int g_v6_net_hash_is_tuple = 1;

static const char g_hex_digits[16] = "0123456789abcdef";
static int8_t g_hex_lut[256];

static void init_v6_masks(void) {
    for (int i = 0; i < 256; i++) g_hex_lut[i] = -1;
    for (int c = '0'; c <= '9'; c++) g_hex_lut[c] = (int8_t)(c - '0');
    for (int c = 'a'; c <= 'f'; c++) g_hex_lut[c] = (int8_t)(c - 'a' + 10);
    for (int c = 'A'; c <= 'F'; c++) g_hex_lut[c] = (int8_t)(c - 'A' + 10);
    g_v6_mask_hi[0] = 0ULL;
    g_v6_mask_lo[0] = 0ULL;
    for (int p = 1; p <= 63; p++) {
        g_v6_mask_hi[p] = (~0ULL) << (64 - p);
        g_v6_mask_lo[p] = 0ULL;
    }
    g_v6_mask_hi[64] = ~0ULL;
    g_v6_mask_lo[64] = 0ULL;
    for (int p = 65; p <= 127; p++) {
        g_v6_mask_hi[p] = ~0ULL;
        g_v6_mask_lo[p] = (~0ULL) << (128 - p);
    }
    g_v6_mask_hi[128] = ~0ULL;
    g_v6_mask_lo[128] = ~0ULL;
}

static inline int u128_eq(U128 a, U128 b) {
    return a.hi == b.hi && a.lo == b.lo;
}

static inline int u128_cmp(U128 a, U128 b) {
    if (a.hi != b.hi) return (a.hi < b.hi) ? -1 : 1;
    if (a.lo != b.lo) return (a.lo < b.lo) ? -1 : 1;
    return 0;
}

static inline int u128_in_rule(U128 ip, const CIDR6Rule *r) {
    return ((ip.hi & r->mask.hi) == r->net.hi) && ((ip.lo & r->mask.lo) == r->net.lo);
}

static inline int u128_is_v4mapped(U128 ip) {
    return ip.hi == 0ULL && ((ip.lo >> 32) == 0xFFFFULL);
}

static int parse_ipv6_ascii(const char *s, Py_ssize_t len, U128 *out) {
    if (len < 2 || len > 45) return -1;
    uint16_t left[8];
    uint16_t right[8];
    int n_left = 0;
    int n_right = 0;
    int has_dc = 0;
    Py_ssize_t i = 0;

    if (s[0] == ':') {
        if (s[1] != ':') return -1;
        has_dc = 1;
        i = 2;
        if (i == len) {
            out->hi = 0ULL;
            out->lo = 0ULL;
            return 0;
        }
        if (s[i] == ':') return -1;
    }

    while (i < len) {
        Py_ssize_t tok_start = i;
        uint16_t hval = 0U;
        int digits = 0;
        while (i < len) {
            unsigned char ch = (unsigned char)s[i];
            int8_t hv = g_hex_lut[ch];
            if (hv >= 0) {
                if (digits == 4) return -1;
                hval = (uint16_t)((hval << 4) | (uint16_t)hv);
                digits++;
                i++;
                continue;
            }
            if (ch == ':') break;
            if (ch == '.') {
                /* Rare embedded IPv4 tail: parse remaining slice strictly */
                uint32_t v4 = 0U;
                if (parse_ipv4_ascii(s + tok_start, len - tok_start, &v4) != 0) return -1;
                if (has_dc) {
                    if (n_right > 6) return -1;
                    right[n_right++] = (uint16_t)((v4 >> 16) & 0xFFFFU);
                    right[n_right++] = (uint16_t)(v4 & 0xFFFFU);
                } else {
                    if (n_left > 6) return -1;
                    left[n_left++] = (uint16_t)((v4 >> 16) & 0xFFFFU);
                    left[n_left++] = (uint16_t)(v4 & 0xFFFFU);
                }
                i = len;
                goto done_parse;
            }
            return -1;
        }

        if (digits == 0) return -1;
        if (has_dc) {
            if (n_right >= 8) return -1;
            right[n_right++] = hval;
        } else {
            if (n_left >= 8) return -1;
            left[n_left++] = hval;
        }

        if (i == len) break;
        /* s[i] == ':' */
        i++;
        if (i == len) return -1; /* Trailing single ':' */
        if (s[i] == ':') {
            if (has_dc) return -1; /* Duplicate '::' */
            has_dc = 1;
            i++;
            if (i == len) break; /* Trailing '::' */
            if (s[i] == ':') return -1; /* ':::' */
        }
    }

done_parse:
    if (!has_dc) {
        if (n_left != 8) return -1;
    } else {
        if (n_left + n_right > 7) return -1;
    }

    uint16_t h[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (int k = 0; k < n_left; k++) h[k] = left[k];
    for (int k = 0; k < n_right; k++) h[8 - n_right + k] = right[k];

    out->hi = ((uint64_t)h[0] << 48) | ((uint64_t)h[1] << 32) | ((uint64_t)h[2] << 16) | (uint64_t)h[3];
    out->lo = ((uint64_t)h[4] << 48) | ((uint64_t)h[5] << 32) | ((uint64_t)h[6] << 16) | (uint64_t)h[7];
    return 0;
}

static Py_ssize_t format_ipv6_compressed_buf(U128 ip, char *buf) {
    if (g_v6_fmt_ipv4_mapped && u128_is_v4mapped(ip)) {
        memcpy(buf, "::ffff:", 7);
        Py_ssize_t n4 = format_ipv4_buf((uint32_t)(ip.lo & 0xFFFFFFFFULL), buf + 7);
        return 7 + n4;
    }
    uint16_t h[8] = {
        (uint16_t)((ip.hi >> 48) & 0xFFFFU),
        (uint16_t)((ip.hi >> 32) & 0xFFFFU),
        (uint16_t)((ip.hi >> 16) & 0xFFFFU),
        (uint16_t)(ip.hi & 0xFFFFU),
        (uint16_t)((ip.lo >> 48) & 0xFFFFU),
        (uint16_t)((ip.lo >> 32) & 0xFFFFU),
        (uint16_t)((ip.lo >> 16) & 0xFFFFU),
        (uint16_t)(ip.lo & 0xFFFFU),
    };
    int best_start = -1, best_len = 0;
    int cur_start = -1, cur_len = 0;
    for (int i = 0; i < 8; i++) {
        if (h[i] == 0U) {
            if (cur_start < 0) {
                cur_start = i;
                cur_len = 1;
            } else {
                cur_len++;
            }
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) {
        best_start = -1;
        best_len = 0;
    }

    Py_ssize_t pos = 0;
    for (int i = 0; i < 8; i++) {
        if (i == best_start) {
            buf[pos++] = ':';
            buf[pos++] = ':';
            i += best_len - 1;
            continue;
        }
        if (i > 0 && !(best_start >= 0 && i == best_start + best_len)) {
            buf[pos++] = ':';
        }
        uint16_t v = h[i];
        if (v == 0U) {
            buf[pos++] = '0';
        } else {
            int started = 0;
            for (int shift = 12; shift >= 0; shift -= 4) {
                uint8_t nib = (uint8_t)((v >> shift) & 0xFU);
                if (nib != 0U || started) {
                    buf[pos++] = g_hex_digits[nib];
                    started = 1;
                }
            }
        }
    }
    buf[pos] = '\0';
    return pos;
}

static Py_ssize_t format_ipv6_exploded_buf(U128 ip, char *buf) {
    if (g_v6_fmt_ipv4_mapped && u128_is_v4mapped(ip)) {
        memcpy(buf, "0000:0000:0000:0000:0000:ffff:", 30);
        Py_ssize_t n4 = format_ipv4_buf((uint32_t)(ip.lo & 0xFFFFFFFFULL), buf + 30);
        return 30 + n4;
    }
    uint16_t h[8] = {
        (uint16_t)((ip.hi >> 48) & 0xFFFFU),
        (uint16_t)((ip.hi >> 32) & 0xFFFFU),
        (uint16_t)((ip.hi >> 16) & 0xFFFFU),
        (uint16_t)(ip.hi & 0xFFFFU),
        (uint16_t)((ip.lo >> 48) & 0xFFFFU),
        (uint16_t)((ip.lo >> 32) & 0xFFFFU),
        (uint16_t)((ip.lo >> 16) & 0xFFFFU),
        (uint16_t)(ip.lo & 0xFFFFU),
    };
    Py_ssize_t pos = 0;
    for (int i = 0; i < 8; i++) {
        if (i > 0) buf[pos++] = ':';
        uint16_t v = h[i];
        buf[pos++] = g_hex_digits[(v >> 12) & 0xFU];
        buf[pos++] = g_hex_digits[(v >> 8) & 0xFU];
        buf[pos++] = g_hex_digits[(v >> 4) & 0xFU];
        buf[pos++] = g_hex_digits[v & 0xFU];
    }
    buf[pos] = '\0';
    return pos;
}

static int u128_from_pylong(PyObject *obj, U128 *out) {
    if (!PyLong_Check(obj)) return -1;
    unsigned long long lo_v = PyLong_AsUnsignedLongLong(obj);
    if (!(lo_v == (unsigned long long)-1 && PyErr_Occurred())) {
        out->hi = 0ULL;
        out->lo = (uint64_t)lo_v;
        return 0;
    }
    PyErr_Clear();
    PyObject *zero = PyLong_FromLong(0);
    if (!zero) return -1;
    int lt0 = PyObject_RichCompareBool(obj, zero, Py_LT);
    Py_DECREF(zero);
    if (lt0 != 0) return -1;
    PyObject *sh = PyLong_FromLong(64);
    if (!sh) return -1;
    PyObject *hi_obj = PyNumber_Rshift(obj, sh);
    Py_DECREF(sh);
    if (!hi_obj) return -1;
    unsigned long long hi_v = PyLong_AsUnsignedLongLong(hi_obj);
    Py_DECREF(hi_obj);
    if (hi_v == (unsigned long long)-1 && PyErr_Occurred()) {
        PyErr_Clear();
        return -1;
    }
    unsigned long long lo_m = PyLong_AsUnsignedLongLongMask(obj);
    if (lo_m == (unsigned long long)-1 && PyErr_Occurred()) {
        PyErr_Clear();
        return -1;
    }
    out->hi = (uint64_t)hi_v;
    out->lo = (uint64_t)lo_m;
    return 0;
}

static PyObject *u128_to_pylong(U128 v) {
    if (v.hi == 0ULL) {
        return PyLong_FromUnsignedLongLong(v.lo);
    }
    PyObject *hi_o = PyLong_FromUnsignedLongLong(v.hi);
    PyObject *sh = PyLong_FromLong(64);
    PyObject *lo_o = PyLong_FromUnsignedLongLong(v.lo);
    if (!hi_o || !sh || !lo_o) {
        Py_XDECREF(hi_o); Py_XDECREF(sh); Py_XDECREF(lo_o);
        return NULL;
    }
    PyObject *shifted = PyNumber_Lshift(hi_o, sh);
    Py_DECREF(hi_o); Py_DECREF(sh);
    if (!shifted) {
        Py_DECREF(lo_o);
        return NULL;
    }
    PyObject *res = PyNumber_Or(shifted, lo_o);
    Py_DECREF(shifted); Py_DECREF(lo_o);
    return res;
}

static void u128_to_bytes16(U128 v, unsigned char b[16]) {
    for (int i = 0; i < 8; i++) {
        b[i]     = (unsigned char)((v.hi >> (56 - 8 * i)) & 0xFFU);
        b[8 + i] = (unsigned char)((v.lo >> (56 - 8 * i)) & 0xFFU);
    }
}

static U128 u128_from_bytes16(const unsigned char *b) {
    U128 v = {0ULL, 0ULL};
    for (int i = 0; i < 8; i++) {
        v.hi = (v.hi << 8) | (uint64_t)b[i];
        v.lo = (v.lo << 8) | (uint64_t)b[8 + i];
    }
    return v;
}

static int addr6_is_private(U128 ip) {
    if (g_v6_v4mapped_priv_delegates && u128_is_v4mapped(ip)) {
        return addr_is_private_u32((uint32_t)(ip.lo & 0xFFFFFFFFULL));
    }
    int matched = 0;
    for (int i = 0; i < g_v6_n_priv_nets; i++) {
        if (u128_in_rule(ip, &g_v6_priv_nets[i])) {
            matched = 1;
            break;
        }
    }
    if (!matched) return 0;
    for (int i = 0; i < g_v6_n_priv_exc; i++) {
        if (u128_in_rule(ip, &g_v6_priv_exc[i])) return 0;
    }
    return 1;
}

static int addr6_is_global(U128 ip) {
    if (g_v6_v4mapped_glob_delegates && u128_is_v4mapped(ip)) {
        return addr_is_global_u32((uint32_t)(ip.lo & 0xFFFFFFFFULL));
    }
    return !addr6_is_private(ip);
}

static int addr6_is_reserved(U128 ip) {
    if (g_v6_v4mapped_prop_delegates && u128_is_v4mapped(ip)) {
        uint32_t v4 = (uint32_t)(ip.lo & 0xFFFFFFFFULL);
        return (v4 & g_reserved.mask) == g_reserved.net;
    }
    for (int i = 0; i < g_v6_n_res_nets; i++) {
        if (u128_in_rule(ip, &g_v6_res_nets[i])) return 1;
    }
    return 0;
}

static int addr6_is_loopback(U128 ip) {
    if (g_v6_v4mapped_prop_delegates && u128_is_v4mapped(ip)) {
        uint32_t v4 = (uint32_t)(ip.lo & 0xFFFFFFFFULL);
        return (v4 & g_loopback.mask) == g_loopback.net;
    }
    return ip.hi == 0ULL && ip.lo == 1ULL;
}

static int addr6_is_unspecified(U128 ip) {
    if (g_v6_v4mapped_prop_delegates && u128_is_v4mapped(ip)) {
        uint32_t v4 = (uint32_t)(ip.lo & 0xFFFFFFFFULL);
        return v4 == g_unspecified;
    }
    return ip.hi == 0ULL && ip.lo == 0ULL;
}

static int addr6_is_link_local(U128 ip) {
    if (g_v6_v4mapped_prop_delegates && u128_is_v4mapped(ip)) {
        uint32_t v4 = (uint32_t)(ip.lo & 0xFFFFFFFFULL);
        return (v4 & g_linklocal.mask) == g_linklocal.net;
    }
    return u128_in_rule(ip, &g_v6_linklocal);
}

static int addr6_is_multicast(U128 ip) {
    if (g_v6_v4mapped_prop_delegates && u128_is_v4mapped(ip)) {
        uint32_t v4 = (uint32_t)(ip.lo & 0xFFFFFFFFULL);
        return (v4 & g_multicast.mask) == g_multicast.net;
    }
    return u128_in_rule(ip, &g_v6_multicast);
}

static int addr6_is_site_local(U128 ip) {
    return u128_in_rule(ip, &g_v6_sitelocal);
}

/* ---- FastIPv6AddrObject ---- */
typedef struct {
    PyObject_HEAD
    U128 ip;
    PyObject *scope_id;
} FastIPv6AddrObject;

static PyTypeObject FastIPv6AddrType;

static PyObject *make_addr6_obj_scoped(U128 ip, PyObject *scope_id) {
    FastIPv6AddrObject *obj = PyObject_New(FastIPv6AddrObject, &FastIPv6AddrType);
    if (!obj) return NULL;
    obj->ip = ip;
    Py_XINCREF(scope_id);
    obj->scope_id = scope_id;
    return (PyObject *)obj;
}

static PyObject *make_addr6_obj(U128 ip) {
    return make_addr6_obj_scoped(ip, NULL);
}

static void addr6_dealloc(FastIPv6AddrObject *self) {
    Py_XDECREF(self->scope_id);
    Py_TYPE(self)->tp_free((PyObject *)self);
}

/* Returns 0 on success, -1 on parse failure (no exception set), -2 on Python error (OOM). */
static int parse_ipv6_unicode(PyObject *obj, U128 *out_ip, PyObject **out_scope) {
    if (PyUnicode_IS_COMPACT_ASCII(obj)) {
        const char *s = (const char *)PyUnicode_1BYTE_DATA(obj);
        Py_ssize_t len = PyUnicode_GET_LENGTH(obj);
        const char *pct = (const char *)memchr(s, '%', (size_t)len);
        if (!pct) {
            if (parse_ipv6_ascii(s, len, out_ip) != 0) return -1;
            if (out_scope) *out_scope = NULL;
            return 0;
        }
        if (memchr(s, '/', (size_t)len) != NULL) return -1;
        Py_ssize_t lhs_len = (Py_ssize_t)(pct - s);
        Py_ssize_t rhs_len = len - lhs_len - 1;
        const char *rhs = pct + 1;
        if (rhs_len <= 0 || memchr(rhs, '%', (size_t)rhs_len) != NULL) return -1;
        if (parse_ipv6_ascii(s, lhs_len, out_ip) != 0) return -1;
        if (out_scope) {
            PyObject *sc = PyUnicode_FromStringAndSize(rhs, rhs_len);
            if (!sc) return -2;
            *out_scope = sc;
        }
        return 0;
    }
    Py_ssize_t ulen = PyUnicode_GET_LENGTH(obj);
    if (PyUnicode_FindChar(obj, '/', 0, ulen, 1) >= 0) return -1;
    Py_ssize_t pidx = PyUnicode_FindChar(obj, '%', 0, ulen, 1);
    if (pidx <= 0 || pidx >= ulen - 1) return -1;
    if (PyUnicode_FindChar(obj, '%', pidx + 1, ulen, 1) >= 0) return -1;
    PyObject *prefix = PyUnicode_Substring(obj, 0, pidx);
    if (!prefix) return -2;
    if (!PyUnicode_IS_COMPACT_ASCII(prefix)) {
        Py_DECREF(prefix);
        return -1;
    }
    const char *ps = (const char *)PyUnicode_1BYTE_DATA(prefix);
    Py_ssize_t plen = PyUnicode_GET_LENGTH(prefix);
    int rc = parse_ipv6_ascii(ps, plen, out_ip);
    Py_DECREF(prefix);
    if (rc != 0) return -1;
    if (out_scope) {
        PyObject *sc = PyUnicode_Substring(obj, pidx + 1, ulen);
        if (!sc) return -2;
        *out_scope = sc;
    }
    return 0;
}

static int coerce_addr6_u128_scoped(PyObject *obj, U128 *out, PyObject **out_scope) {
    if (Py_IS_TYPE(obj, &FastIPv6AddrType)) {
        FastIPv6AddrObject *a = (FastIPv6AddrObject *)obj;
        *out = a->ip;
        if (out_scope) {
            Py_XINCREF(a->scope_id);
            *out_scope = a->scope_id;
        }
        return 0;
    }
    if (PyUnicode_Check(obj)) {
        int rc = parse_ipv6_unicode(obj, out, out_scope);
        if (rc == 0) return 0;
        if (rc == -2) return -1;
        PyErr_Format(g_addr_val_err, "Invalid IPv6 address: %R", obj);
        return -1;
    }
    if (PyBytes_Check(obj)) {
        if (PyBytes_GET_SIZE(obj) != 16) {
            PyErr_Format(g_addr_val_err, "Expected 16 bytes for IPv6Address, got %zd", PyBytes_GET_SIZE(obj));
            return -1;
        }
        *out = u128_from_bytes16((const unsigned char *)PyBytes_AS_STRING(obj));
        if (out_scope) *out_scope = NULL;
        return 0;
    }
    if (PyLong_Check(obj)) {
        if (u128_from_pylong(obj, out) != 0) {
            PyErr_Format(g_addr_val_err, "IPv6 integer out of range: %R", obj);
            return -1;
        }
        if (out_scope) *out_scope = NULL;
        return 0;
    }
    /* Stdlib ipaddress.IPv6Address duck-type */
    PyObject *ver = PyObject_GetAttrString(obj, "version");
    if (ver) {
        long v = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (v == 6 && !PyErr_Occurred() && !PyObject_HasAttrString(obj, "prefixlen")) {
            PyObject *ip_i = PyObject_GetAttrString(obj, "_ip");
            if (ip_i) {
                int rc = u128_from_pylong(ip_i, out);
                Py_DECREF(ip_i);
                if (rc == 0) {
                    if (out_scope) {
                        PyObject *sc = PyObject_GetAttrString(obj, "scope_id");
                        if (!sc) {
                            PyErr_Clear();
                            *out_scope = NULL;
                        } else if (sc == Py_None || !PyUnicode_Check(sc)) {
                            Py_DECREF(sc);
                            *out_scope = NULL;
                        } else {
                            *out_scope = sc;
                        }
                    }
                    return 0;
                }
            }
        }
    }
    PyErr_Clear();
    PyErr_Format(g_addr_val_err, "Expected valid IPv6 address, got %R", obj);
    return -1;
}

static int coerce_addr6_u128(PyObject *obj, U128 *out) {
    return coerce_addr6_u128_scoped(obj, out, NULL);
}

static inline int fast_coerce_addr6_u128(PyObject *obj, U128 *out) {
    if (PyUnicode_Check(obj)) {
        int rc = parse_ipv6_unicode(obj, out, NULL);
        if (rc == 0) return 0;
        if (rc == -2) return -1;
        PyErr_Format(g_addr_val_err, "Invalid IPv6 address: %R", obj);
        return -1;
    }
    if (Py_IS_TYPE(obj, &FastIPv6AddrType)) {
        *out = ((FastIPv6AddrObject *)obj)->ip;
        return 0;
    }
    return coerce_addr6_u128_scoped(obj, out, NULL);
}

static PyObject *addr6_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"address", NULL};
    PyObject *arg = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O:IPv6Address", kwlist, &arg)) return NULL;
    U128 ip = {0ULL, 0ULL};
    PyObject *scope_id = NULL;
    if (coerce_addr6_u128_scoped(arg, &ip, &scope_id) != 0) return NULL;
    FastIPv6AddrObject *self = (FastIPv6AddrObject *)type->tp_alloc(type, 0);
    if (!self) {
        Py_XDECREF(scope_id);
        return NULL;
    }
    self->ip = ip;
    self->scope_id = scope_id;
    return (PyObject *)self;
}

static PyObject *addr6_str(PyObject *obj) {
    FastIPv6AddrObject *a = (FastIPv6AddrObject *)obj;
    char buf[64];
    Py_ssize_t n = format_ipv6_compressed_buf(a->ip, buf);
    if (!a->scope_id) {
        return PyUnicode_FromStringAndSize(buf, n);
    }
    buf[n++] = '%';
    PyObject *pfx = PyUnicode_FromStringAndSize(buf, n);
    if (!pfx) return NULL;
    PyObject *res = PyUnicode_Concat(pfx, a->scope_id);
    Py_DECREF(pfx);
    return res;
}

static PyObject *addr6_repr(PyObject *obj) {
    FastIPv6AddrObject *a = (FastIPv6AddrObject *)obj;
    if (!a->scope_id) {
        char buf[64];
        format_ipv6_compressed_buf(a->ip, buf);
        return PyUnicode_FromFormat("IPv6Address('%s')", buf);
    }
    PyObject *s = addr6_str(obj);
    if (!s) return NULL;
    PyObject *r = PyUnicode_FromFormat("IPv6Address(%R)", s);
    Py_DECREF(s);
    return r;
}

static PyObject *addr6_int(PyObject *obj) {
    return u128_to_pylong(((FastIPv6AddrObject *)obj)->ip);
}

static Py_hash_t addr6_hash(PyObject *obj) {
    FastIPv6AddrObject *a = (FastIPv6AddrObject *)obj;
    PyObject *ip_o = u128_to_pylong(a->ip);
    if (!ip_o) return -1;
    Py_hash_t h;
    if (g_v6_addr_hash_is_tuple) {
        PyObject *tup = PyTuple_New(2);
        if (!tup) { Py_DECREF(ip_o); return -1; }
        PyTuple_SET_ITEM(tup, 0, ip_o);
        PyObject *sc = a->scope_id ? a->scope_id : Py_None;
        Py_INCREF(sc);
        PyTuple_SET_ITEM(tup, 1, sc);
        h = PyObject_Hash(tup);
        Py_DECREF(tup);
    } else {
        h = PyObject_Hash(ip_o);
        Py_DECREF(ip_o);
    }
    return h;
}

static PyObject *addr6_add(PyObject *a, PyObject *b) {
    if (!(Py_IS_TYPE(a, &FastIPv6AddrType) && PyLong_Check(b))) {
        Py_RETURN_NOTIMPLEMENTED;
    }
    PyObject *ip_o = u128_to_pylong(((FastIPv6AddrObject *)a)->ip);
    if (!ip_o) return NULL;
    PyObject *sum_o = PyNumber_Add(ip_o, b);
    Py_DECREF(ip_o);
    if (!sum_o) return NULL;
    U128 res = {0ULL, 0ULL};
    if (u128_from_pylong(sum_o, &res) != 0) {
        Py_DECREF(sum_o);
        PyErr_SetString(g_addr_val_err, "Resulting IPv6 address out of range");
        return NULL;
    }
    Py_DECREF(sum_o);
    return make_addr6_obj(res);
}

static PyObject *addr6_sub(PyObject *a, PyObject *b) {
    if (!(Py_IS_TYPE(a, &FastIPv6AddrType) && PyLong_Check(b))) {
        Py_RETURN_NOTIMPLEMENTED;
    }
    PyObject *ip_o = u128_to_pylong(((FastIPv6AddrObject *)a)->ip);
    if (!ip_o) return NULL;
    PyObject *diff_o = PyNumber_Subtract(ip_o, b);
    Py_DECREF(ip_o);
    if (!diff_o) return NULL;
    U128 res = {0ULL, 0ULL};
    if (u128_from_pylong(diff_o, &res) != 0) {
        Py_DECREF(diff_o);
        PyErr_SetString(g_addr_val_err, "Resulting IPv6 address out of range");
        return NULL;
    }
    Py_DECREF(diff_o);
    return make_addr6_obj(res);
}

static PyObject *addr6_richcmp(PyObject *a, PyObject *b, int op) {
    FastIPv6AddrObject *fa = (FastIPv6AddrObject *)a;
    U128 va = fa->ip;
    U128 vb = {0ULL, 0ULL};
    PyObject *sa = fa->scope_id;
    PyObject *sb = NULL;
    PyObject *sb_owned = NULL;

    if (Py_IS_TYPE(b, &FastIPv6AddrType)) {
        FastIPv6AddrObject *fb = (FastIPv6AddrObject *)b;
        vb = fb->ip;
        sb = fb->scope_id;
    } else {
        PyObject *ver = PyObject_GetAttrString(b, "version");
        if (!ver) { PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }
        long v = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (PyErr_Occurred() || v != 6) {
            PyErr_Clear();
            if (op == Py_EQ) Py_RETURN_FALSE;
            if (op == Py_NE) Py_RETURN_TRUE;
            if (v == 4) {
                PyErr_Format(PyExc_TypeError, "%R and %R are not of the same version", a, b);
                return NULL;
            }
            Py_RETURN_NOTIMPLEMENTED;
        }
        if (PyObject_HasAttrString(b, "prefixlen")) Py_RETURN_NOTIMPLEMENTED;
        PyObject *bi = PyObject_GetAttrString(b, "_ip");
        if (!bi) { PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }
        int rc = u128_from_pylong(bi, &vb);
        Py_DECREF(bi);
        if (rc != 0) Py_RETURN_NOTIMPLEMENTED;
        PyObject *sc = PyObject_GetAttrString(b, "scope_id");
        if (!sc) {
            PyErr_Clear();
        } else if (sc == Py_None || !PyUnicode_Check(sc)) {
            Py_DECREF(sc);
        } else {
            sb = sc;
            sb_owned = sc;
        }
    }

    int c = u128_cmp(va, vb);
    if (c != 0) {
        Py_XDECREF(sb_owned);
        switch (op) {
            case Py_EQ: Py_RETURN_FALSE;
            case Py_NE: Py_RETURN_TRUE;
            case Py_LT: return PyBool_FromLong(c < 0);
            case Py_LE: return PyBool_FromLong(c <= 0);
            case Py_GT: return PyBool_FromLong(c > 0);
            case Py_GE: return PyBool_FromLong(c >= 0);
            default: Py_RETURN_NOTIMPLEMENTED;
        }
    }
    int scope_eq;
    if (sa == sb) {
        scope_eq = 1;
    } else if (sa == NULL || sb == NULL) {
        scope_eq = 0;
    } else {
        scope_eq = PyObject_RichCompareBool(sa, sb, Py_EQ);
        if (scope_eq < 0) {
            Py_XDECREF(sb_owned);
            return NULL;
        }
    }
    Py_XDECREF(sb_owned);
    switch (op) {
        case Py_EQ: return PyBool_FromLong(scope_eq);
        case Py_NE: return PyBool_FromLong(!scope_eq);
        case Py_LT: Py_RETURN_FALSE;
        case Py_LE: return PyBool_FromLong(scope_eq);
        case Py_GT: return PyBool_FromLong(!scope_eq);
        case Py_GE: Py_RETURN_TRUE;
        default: Py_RETURN_NOTIMPLEMENTED;
    }
}

static PyObject *addr6_get_ver(PyObject *o, void *c) { (void)o; (void)c; return PyLong_FromLong(6); }
static PyObject *addr6_get_maxp(PyObject *o, void *c) { (void)o; (void)c; return PyLong_FromLong(128); }
static PyObject *addr6_get_ip(PyObject *o, void *c) { (void)c; return u128_to_pylong(((FastIPv6AddrObject *)o)->ip); }
static PyObject *addr6_get_packed(PyObject *o, void *c) {
    (void)c;
    unsigned char b[16];
    u128_to_bytes16(((FastIPv6AddrObject *)o)->ip, b);
    return PyBytes_FromStringAndSize((const char *)b, 16);
}
static PyObject *addr6_get_compressed(PyObject *o, void *c) { (void)c; return addr6_str(o); }
static PyObject *addr6_get_exploded(PyObject *o, void *c) {
    (void)c;
    FastIPv6AddrObject *a = (FastIPv6AddrObject *)o;
    char buf[64];
    Py_ssize_t n = format_ipv6_exploded_buf(a->ip, buf);
    if (!a->scope_id) {
        return PyUnicode_FromStringAndSize(buf, n);
    }
    buf[n++] = '%';
    PyObject *pfx = PyUnicode_FromStringAndSize(buf, n);
    if (!pfx) return NULL;
    PyObject *res = PyUnicode_Concat(pfx, a->scope_id);
    Py_DECREF(pfx);
    return res;
}
static PyObject *addr6_get_scope_id(PyObject *o, void *c) {
    (void)c;
    PyObject *sc = ((FastIPv6AddrObject *)o)->scope_id;
    if (!sc) Py_RETURN_NONE;
    Py_INCREF(sc);
    return sc;
}
static PyObject *addr6_get_priv(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_private(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_glob(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_global(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_res(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_reserved(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_lb(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_loopback(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_unspec(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_unspecified(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_ll(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_link_local(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_sl(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_site_local(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_mc(PyObject *o, void *c) { (void)c; return PyBool_FromLong(addr6_is_multicast(((FastIPv6AddrObject *)o)->ip)); }
static PyObject *addr6_get_v4mapped(PyObject *o, void *c) {
    (void)c;
    U128 ip = ((FastIPv6AddrObject *)o)->ip;
    if (!u128_is_v4mapped(ip)) Py_RETURN_NONE;
    return make_addr_obj((uint32_t)(ip.lo & 0xFFFFFFFFULL));
}
static PyObject *addr6_get_sixtofour(PyObject *o, void *c) {
    (void)c;
    U128 ip = ((FastIPv6AddrObject *)o)->ip;
    if ((ip.hi >> 48) != 0x2002ULL) Py_RETURN_NONE;
    return make_addr_obj((uint32_t)((ip.hi >> 16) & 0xFFFFFFFFULL));
}
static PyObject *addr6_get_teredo(PyObject *o, void *c) {
    (void)c;
    U128 ip = ((FastIPv6AddrObject *)o)->ip;
    if ((ip.hi >> 32) != 0x20010000ULL) Py_RETURN_NONE;
    PyObject *srv = make_addr_obj((uint32_t)(ip.hi & 0xFFFFFFFFULL));
    PyObject *cli = make_addr_obj((uint32_t)(~ip.lo & 0xFFFFFFFFULL));
    if (!srv || !cli) { Py_XDECREF(srv); Py_XDECREF(cli); return NULL; }
    PyObject *tup = PyTuple_New(2);
    if (!tup) { Py_DECREF(srv); Py_DECREF(cli); return NULL; }
    PyTuple_SET_ITEM(tup, 0, srv);
    PyTuple_SET_ITEM(tup, 1, cli);
    return tup;
}

static PyNumberMethods addr6_as_number = {
    .nb_add = addr6_add,
    .nb_subtract = addr6_sub,
    .nb_int = addr6_int,
};

static PyGetSetDef addr6_getset[] = {
    {"version", addr6_get_ver, NULL, NULL, NULL},
    {"max_prefixlen", addr6_get_maxp, NULL, NULL, NULL},
    {"_ip", addr6_get_ip, NULL, NULL, NULL},
    {"scope_id", addr6_get_scope_id, NULL, NULL, NULL},
    {"packed", addr6_get_packed, NULL, NULL, NULL},
    {"compressed", addr6_get_compressed, NULL, NULL, NULL},
    {"exploded", addr6_get_exploded, NULL, NULL, NULL},
    {"is_private", addr6_get_priv, NULL, NULL, NULL},
    {"is_global", addr6_get_glob, NULL, NULL, NULL},
    {"is_reserved", addr6_get_res, NULL, NULL, NULL},
    {"is_loopback", addr6_get_lb, NULL, NULL, NULL},
    {"is_unspecified", addr6_get_unspec, NULL, NULL, NULL},
    {"is_link_local", addr6_get_ll, NULL, NULL, NULL},
    {"is_site_local", addr6_get_sl, NULL, NULL, NULL},
    {"is_multicast", addr6_get_mc, NULL, NULL, NULL},
    {"ipv4_mapped", addr6_get_v4mapped, NULL, NULL, NULL},
    {"sixtofour", addr6_get_sixtofour, NULL, NULL, NULL},
    {"teredo", addr6_get_teredo, NULL, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}
};

static PyTypeObject FastIPv6AddrType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fast_ipaddress.IPv6Address",
    .tp_basicsize = sizeof(FastIPv6AddrObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)addr6_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Zero-copy CPython C-API IPv6Address",
    .tp_new = addr6_new,
    .tp_repr = addr6_repr,
    .tp_str = addr6_str,
    .tp_hash = addr6_hash,
    .tp_richcompare = addr6_richcmp,
    .tp_as_number = &addr6_as_number,
    .tp_getset = addr6_getset,
};

/* ---- FastIPv6NetObject ---- */
typedef struct {
    PyObject_HEAD
    U128 net;
    U128 mask;
    uint8_t plen;
    PyObject *scope_id;
} FastIPv6NetObject;

static PyTypeObject FastIPv6NetType;

static PyObject *make_net6_obj_scoped(U128 net, U128 mask, uint8_t plen, PyObject *scope_id) {
    FastIPv6NetObject *obj = PyObject_New(FastIPv6NetObject, &FastIPv6NetType);
    if (!obj) return NULL;
    obj->net = net;
    obj->mask = mask;
    obj->plen = plen;
    Py_XINCREF(scope_id);
    obj->scope_id = scope_id;
    return (PyObject *)obj;
}

static PyObject *make_net6_obj(U128 net, U128 mask, uint8_t plen) {
    return make_net6_obj_scoped(net, mask, plen, NULL);
}

static void net6_dealloc(FastIPv6NetObject *self) {
    Py_XDECREF(self->scope_id);
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static int parse_v6_plen_ascii(const char *rhs, Py_ssize_t rhs_len, uint8_t *out_plen, PyObject *err_ctx) {
    if (rhs_len <= 0) {
        PyErr_Format(g_netmask_val_err, "Invalid IPv6 prefix length in %R", err_ctx);
        return -1;
    }
    long pval = 0;
    for (Py_ssize_t k = 0; k < rhs_len; k++) {
        if (rhs[k] < '0' || rhs[k] > '9') {
            PyErr_Format(g_netmask_val_err, "Invalid IPv6 prefix length in %R", err_ctx);
            return -1;
        }
        pval = pval * 10 + (rhs[k] - '0');
        if (pval > 128) {
            PyErr_Format(g_netmask_val_err, "Prefix length out of range in %R", err_ctx);
            return -1;
        }
    }
    *out_plen = (uint8_t)pval;
    return 0;
}

static int parse_network6_obj_scoped(
    PyObject *arg,
    int strict,
    U128 *out_net,
    U128 *out_mask,
    uint8_t *out_plen,
    PyObject **out_scope
) {
    if (Py_IS_TYPE(arg, &FastIPv6NetType)) {
        FastIPv6NetObject *n = (FastIPv6NetObject *)arg;
        *out_net = n->net;
        *out_mask = n->mask;
        *out_plen = n->plen;
        if (out_scope) {
            Py_XINCREF(n->scope_id);
            *out_scope = n->scope_id;
        }
        return 0;
    }
    if (PyUnicode_Check(arg)) {
        U128 ip = {0ULL, 0ULL};
        uint8_t plen = 128;
        PyObject *sc = NULL;
        if (PyUnicode_IS_COMPACT_ASCII(arg)) {
            const char *s = (const char *)PyUnicode_1BYTE_DATA(arg);
            Py_ssize_t len = PyUnicode_GET_LENGTH(arg);
            const char *slash = (const char *)memchr(s, '/', (size_t)len);
            if (!slash) {
                int rc = parse_ipv6_unicode(arg, &ip, out_scope ? &sc : NULL);
                if (rc == -2) return -1;
                if (rc != 0) {
                    PyErr_Format(g_addr_val_err, "Invalid IPv6 network: %R", arg);
                    return -1;
                }
            } else {
                Py_ssize_t lhs_len = (Py_ssize_t)(slash - s);
                Py_ssize_t rhs_len = len - lhs_len - 1;
                const char *rhs = slash + 1;
                if (memchr(rhs, '/', (size_t)rhs_len) != NULL) {
                    PyErr_Format(g_addr_val_err, "Only one '/' permitted in %R", arg);
                    return -1;
                }
                const char *pct = (const char *)memchr(s, '%', (size_t)lhs_len);
                if (!pct) {
                    if (parse_ipv6_ascii(s, lhs_len, &ip) != 0) {
                        PyErr_Format(g_addr_val_err, "Invalid IPv6 network address: %R", arg);
                        return -1;
                    }
                } else {
                    Py_ssize_t addr_len = (Py_ssize_t)(pct - s);
                    Py_ssize_t sc_len = lhs_len - addr_len - 1;
                    if (sc_len <= 0 || memchr(pct + 1, '%', (size_t)sc_len) != NULL ||
                        parse_ipv6_ascii(s, addr_len, &ip) != 0) {
                        PyErr_Format(g_addr_val_err, "Invalid IPv6 network address: %R", arg);
                        return -1;
                    }
                    if (out_scope) {
                        sc = PyUnicode_FromStringAndSize(pct + 1, sc_len);
                        if (!sc) return -1;
                    }
                }
                if (parse_v6_plen_ascii(rhs, rhs_len, &plen, arg) != 0) {
                    Py_XDECREF(sc);
                    return -1;
                }
            }
        } else {
            Py_ssize_t ulen = PyUnicode_GET_LENGTH(arg);
            Py_ssize_t sidx = PyUnicode_FindChar(arg, '/', 0, ulen, 1);
            if (sidx < 0) {
                int rc = parse_ipv6_unicode(arg, &ip, out_scope ? &sc : NULL);
                if (rc == -2) return -1;
                if (rc != 0) {
                    PyErr_Format(g_addr_val_err, "Invalid IPv6 network: %R", arg);
                    return -1;
                }
            } else {
                if (PyUnicode_FindChar(arg, '/', sidx + 1, ulen, 1) >= 0) {
                    PyErr_Format(g_addr_val_err, "Only one '/' permitted in %R", arg);
                    return -1;
                }
                PyObject *lhs_obj = PyUnicode_Substring(arg, 0, sidx);
                PyObject *rhs_obj = PyUnicode_Substring(arg, sidx + 1, ulen);
                if (!lhs_obj || !rhs_obj) {
                    Py_XDECREF(lhs_obj); Py_XDECREF(rhs_obj);
                    return -1;
                }
                int rc = parse_ipv6_unicode(lhs_obj, &ip, out_scope ? &sc : NULL);
                Py_DECREF(lhs_obj);
                if (rc == -2) { Py_DECREF(rhs_obj); return -1; }
                if (rc != 0) {
                    Py_DECREF(rhs_obj);
                    PyErr_Format(g_addr_val_err, "Invalid IPv6 network address: %R", arg);
                    return -1;
                }
                if (!PyUnicode_IS_COMPACT_ASCII(rhs_obj)) {
                    Py_DECREF(rhs_obj);
                    Py_XDECREF(sc);
                    PyErr_Format(g_netmask_val_err, "Invalid IPv6 prefix length in %R", arg);
                    return -1;
                }
                int prc = parse_v6_plen_ascii(
                    (const char *)PyUnicode_1BYTE_DATA(rhs_obj),
                    PyUnicode_GET_LENGTH(rhs_obj),
                    &plen,
                    arg
                );
                Py_DECREF(rhs_obj);
                if (prc != 0) {
                    Py_XDECREF(sc);
                    return -1;
                }
            }
        }
        U128 mask = {g_v6_mask_hi[plen], g_v6_mask_lo[plen]};
        U128 masked = {ip.hi & mask.hi, ip.lo & mask.lo};
        if (!u128_eq(ip, masked)) {
            if (strict) {
                Py_XDECREF(sc);
                PyErr_Format(PyExc_ValueError, "%R has host bits set", arg);
                return -1;
            }
            Py_CLEAR(sc);
        }
        *out_net = masked;
        *out_mask = mask;
        *out_plen = plen;
        if (out_scope) *out_scope = sc;
        return 0;
    }
    if (PyTuple_Check(arg)) {
        Py_ssize_t tlen = PyTuple_GET_SIZE(arg);
        if (tlen == 0) {
            PyErr_SetString(PyExc_IndexError, "tuple index out of range");
            return -1;
        }
        if (tlen == 1) {
            U128 ip = {0ULL, 0ULL};
            PyObject *sc = NULL;
            if (coerce_addr6_u128_scoped(PyTuple_GET_ITEM(arg, 0), &ip, out_scope ? &sc : NULL) != 0) {
                return -1;
            }
            *out_net = ip;
            out_mask->hi = ~0ULL;
            out_mask->lo = ~0ULL;
            *out_plen = 128;
            if (out_scope) *out_scope = sc;
            return 0;
        }
        if (tlen != 2) {
            PyErr_Format(PyExc_ValueError, "Expected 1- or 2-tuple for IPv6Network, got %R", arg);
            return -1;
        }
        U128 ip = {0ULL, 0ULL};
        PyObject *sc = NULL;
        if (coerce_addr6_u128_scoped(PyTuple_GET_ITEM(arg, 0), &ip, out_scope ? &sc : NULL) != 0) {
            return -1;
        }
        PyObject *pobj = PyTuple_GET_ITEM(arg, 1);
        uint8_t plen = 0;
        if (PyLong_Check(pobj)) {
            long pval = PyLong_AsLong(pobj);
            if (pval < 0 || pval > 128 || PyErr_Occurred()) {
                PyErr_Clear();
                Py_XDECREF(sc);
                PyErr_Format(g_netmask_val_err, "Invalid IPv6 prefixlen: %R", pobj);
                return -1;
            }
            plen = (uint8_t)pval;
        } else if (PyUnicode_Check(pobj)) {
            if (!PyUnicode_IS_COMPACT_ASCII(pobj)) {
                Py_XDECREF(sc);
                PyErr_Format(g_netmask_val_err, "Invalid IPv6 prefixlen: %R", pobj);
                return -1;
            }
            if (parse_v6_plen_ascii(
                    (const char *)PyUnicode_1BYTE_DATA(pobj),
                    PyUnicode_GET_LENGTH(pobj),
                    &plen,
                    pobj) != 0) {
                Py_XDECREF(sc);
                return -1;
            }
        } else {
            Py_XDECREF(sc);
            PyErr_Format(g_netmask_val_err, "Invalid IPv6 prefixlen: %R", pobj);
            return -1;
        }
        U128 mask = {g_v6_mask_hi[plen], g_v6_mask_lo[plen]};
        U128 masked = {ip.hi & mask.hi, ip.lo & mask.lo};
        if (!u128_eq(ip, masked)) {
            if (strict) {
                Py_XDECREF(sc);
                PyErr_Format(PyExc_ValueError, "%R has host bits set", arg);
                return -1;
            }
            Py_CLEAR(sc);
        }
        *out_net = masked;
        *out_mask = mask;
        *out_plen = plen;
        if (out_scope) *out_scope = sc;
        return 0;
    }
    /* Single IPv6Address / int / bytes -> /128 */
    if (Py_IS_TYPE(arg, &FastIPv6AddrType) || PyBytes_Check(arg) || PyLong_Check(arg)) {
        U128 ip = {0ULL, 0ULL};
        PyObject *sc = NULL;
        if (coerce_addr6_u128_scoped(arg, &ip, out_scope ? &sc : NULL) != 0) return -1;
        *out_net = ip;
        out_mask->hi = ~0ULL;
        out_mask->lo = ~0ULL;
        *out_plen = 128;
        if (out_scope) *out_scope = sc;
        return 0;
    }
    /* Stdlib IPv6Network or IPv6Address duck-type */
    PyObject *ver = PyObject_GetAttrString(arg, "version");
    if (ver) {
        long v = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (v == 6 && !PyErr_Occurred()) {
            PyObject *na = PyObject_GetAttrString(arg, "network_address");
            PyObject *pl = PyObject_GetAttrString(arg, "prefixlen");
            if (na && pl) {
                U128 ip = {0ULL, 0ULL};
                PyObject *sc = NULL;
                long pv = PyLong_AsLong(pl);
                int rc = coerce_addr6_u128_scoped(na, &ip, out_scope ? &sc : NULL);
                Py_DECREF(na); Py_DECREF(pl);
                if (rc == 0 && !(pv == -1 && PyErr_Occurred()) && pv >= 0 && pv <= 128) {
                    uint8_t plen = (uint8_t)pv;
                    U128 mask = {g_v6_mask_hi[plen], g_v6_mask_lo[plen]};
                    U128 masked = {ip.hi & mask.hi, ip.lo & mask.lo};
                    *out_net = masked;
                    *out_mask = mask;
                    *out_plen = plen;
                    if (out_scope) *out_scope = sc;
                    return 0;
                }
                Py_XDECREF(sc);
            } else {
                Py_XDECREF(na); Py_XDECREF(pl);
                PyErr_Clear();
                U128 ip = {0ULL, 0ULL};
                PyObject *sc = NULL;
                if (coerce_addr6_u128_scoped(arg, &ip, out_scope ? &sc : NULL) == 0) {
                    *out_net = ip;
                    out_mask->hi = ~0ULL;
                    out_mask->lo = ~0ULL;
                    *out_plen = 128;
                    if (out_scope) *out_scope = sc;
                    return 0;
                }
            }
        }
    }
    PyErr_Clear();
    PyErr_Format(g_addr_val_err, "Invalid IPv6 network: %R", arg);
    return -1;
}

static int parse_network6_obj(PyObject *arg, int strict, U128 *out_net, U128 *out_mask, uint8_t *out_plen) {
    return parse_network6_obj_scoped(arg, strict, out_net, out_mask, out_plen, NULL);
}

static Py_ssize_t append_plen_digits(char *buf, uint8_t plen) {
    Py_ssize_t n = 0;
    if (plen >= 100) {
        buf[n++] = (char)('0' + (plen / 100));
        buf[n++] = (char)('0' + ((plen / 10) % 10));
        buf[n++] = (char)('0' + (plen % 10));
    } else if (plen >= 10) {
        buf[n++] = (char)('0' + (plen / 10));
        buf[n++] = (char)('0' + (plen % 10));
    } else {
        buf[n++] = (char)('0' + plen);
    }
    return n;
}

static PyObject *format_cidr6_str(U128 net, uint8_t plen) {
    char buf[72];
    Py_ssize_t n = format_ipv6_compressed_buf(net, buf);
    buf[n++] = '/';
    n += append_plen_digits(buf + n, plen);
    buf[n] = '\0';
    return PyUnicode_FromStringAndSize(buf, n);
}

static PyObject *format_net6_scoped_with_suffix(U128 net, PyObject *scope_id, int exploded, const char *suffix, Py_ssize_t slen) {
    char buf[80];
    Py_ssize_t n = exploded ? format_ipv6_exploded_buf(net, buf) : format_ipv6_compressed_buf(net, buf);
    if (!scope_id) {
        buf[n++] = '/';
        memcpy(buf + n, suffix, (size_t)slen);
        n += slen;
        return PyUnicode_FromStringAndSize(buf, n);
    }
    buf[n++] = '%';
    PyObject *p1 = PyUnicode_FromStringAndSize(buf, n);
    if (!p1) return NULL;
    PyObject *p2 = PyUnicode_Concat(p1, scope_id);
    Py_DECREF(p1);
    if (!p2) return NULL;
    char sbuf[72];
    sbuf[0] = '/';
    memcpy(sbuf + 1, suffix, (size_t)slen);
    PyObject *p3 = PyUnicode_FromStringAndSize(sbuf, 1 + slen);
    if (!p3) { Py_DECREF(p2); return NULL; }
    PyObject *res = PyUnicode_Concat(p2, p3);
    Py_DECREF(p2); Py_DECREF(p3);
    return res;
}

static PyObject *net6_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"address", "strict", NULL};
    PyObject *arg = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:IPv6Network", kwlist, &arg, &strict)) return NULL;
    U128 net = {0ULL, 0ULL}, mask = {0ULL, 0ULL};
    uint8_t plen = 128;
    PyObject *scope_id = NULL;
    if (parse_network6_obj_scoped(arg, strict, &net, &mask, &plen, &scope_id) != 0) return NULL;
    FastIPv6NetObject *self = (FastIPv6NetObject *)type->tp_alloc(type, 0);
    if (!self) {
        Py_XDECREF(scope_id);
        return NULL;
    }
    self->net = net;
    self->mask = mask;
    self->plen = plen;
    self->scope_id = scope_id;
    return (PyObject *)self;
}

static PyObject *net6_str(PyObject *obj) {
    FastIPv6NetObject *n = (FastIPv6NetObject *)obj;
    if (!n->scope_id) {
        return format_cidr6_str(n->net, n->plen);
    }
    char pbuf[4];
    Py_ssize_t pn = append_plen_digits(pbuf, n->plen);
    return format_net6_scoped_with_suffix(n->net, n->scope_id, 0, pbuf, pn);
}

static PyObject *net6_repr(PyObject *obj) {
    PyObject *s = net6_str(obj);
    if (!s) return NULL;
    PyObject *r = PyUnicode_FromFormat("IPv6Network(%R)", s);
    Py_DECREF(s);
    return r;
}

static Py_hash_t net6_hash(PyObject *obj) {
    FastIPv6NetObject *n = (FastIPv6NetObject *)obj;
    if (g_v6_net_hash_is_tuple) {
        PyObject *na = u128_to_pylong(n->net);
        PyObject *nm = u128_to_pylong(n->mask);
        if (!na || !nm) { Py_XDECREF(na); Py_XDECREF(nm); return -1; }
        PyObject *tup = PyTuple_New(2);
        if (!tup) { Py_DECREF(na); Py_DECREF(nm); return -1; }
        PyTuple_SET_ITEM(tup, 0, na);
        PyTuple_SET_ITEM(tup, 1, nm);
        Py_hash_t h = PyObject_Hash(tup);
        Py_DECREF(tup);
        return h;
    } else {
        U128 x = {n->net.hi ^ n->mask.hi, n->net.lo ^ n->mask.lo};
        PyObject *xo = u128_to_pylong(x);
        if (!xo) return -1;
        Py_hash_t h = PyObject_Hash(xo);
        Py_DECREF(xo);
        return h;
    }
}

static int parse_v6_net_like(
    PyObject *other,
    U128 *out_net,
    U128 *out_mask,
    uint8_t *out_plen,
    PyObject **out_scope_owned,
    int *out_is_v4
) {
    if (Py_IS_TYPE(other, &FastIPv6NetType)) {
        FastIPv6NetObject *nb = (FastIPv6NetObject *)other;
        *out_net = nb->net;
        *out_mask = nb->mask;
        *out_plen = nb->plen;
        if (out_scope_owned) *out_scope_owned = NULL;
        *out_is_v4 = 0;
        return 0;
    }
    if (Py_IS_TYPE(other, &FastIPv4NetType)) {
        if (out_scope_owned) *out_scope_owned = NULL;
        *out_is_v4 = 1;
        return 0;
    }
    PyObject *ver = PyObject_GetAttrString(other, "version");
    if (!ver) { PyErr_Clear(); return -1; }
    long v = PyLong_AsLong(ver);
    Py_DECREF(ver);
    if (PyErr_Occurred()) { PyErr_Clear(); return -1; }
    if (v == 4 && PyObject_HasAttrString(other, "prefixlen") && PyObject_HasAttrString(other, "network_address")) {
        if (out_scope_owned) *out_scope_owned = NULL;
        *out_is_v4 = 1;
        return 0;
    }
    if (v == 6) {
        PyObject *na = PyObject_GetAttrString(other, "network_address");
        PyObject *pl = PyObject_GetAttrString(other, "prefixlen");
        if (na && pl) {
            U128 ip = {0ULL, 0ULL};
            PyObject *sc = NULL;
            long pv = PyLong_AsLong(pl);
            int rc = coerce_addr6_u128_scoped(na, &ip, out_scope_owned ? &sc : NULL);
            Py_DECREF(na); Py_DECREF(pl);
            if (rc == 0 && !(pv == -1 && PyErr_Occurred()) && pv >= 0 && pv <= 128) {
                uint8_t plen = (uint8_t)pv;
                U128 mask = {g_v6_mask_hi[plen], g_v6_mask_lo[plen]};
                *out_net = (U128){ip.hi & mask.hi, ip.lo & mask.lo};
                *out_mask = mask;
                *out_plen = plen;
                if (out_scope_owned) *out_scope_owned = sc;
                *out_is_v4 = 0;
                return 0;
            }
            Py_XDECREF(sc);
        } else {
            Py_XDECREF(na); Py_XDECREF(pl);
        }
        if (PyErr_Occurred()) PyErr_Clear();
    }
    return -1;
}

static PyObject *net6_richcmp(PyObject *a, PyObject *b, int op) {
    FastIPv6NetObject *na = (FastIPv6NetObject *)a;
    U128 bnet = {0ULL, 0ULL}, bmask = {0ULL, 0ULL};
    uint8_t bplen = 128;
    PyObject *sb = NULL;
    PyObject *sb_owned = NULL;
    int is_v4 = 0;

    if (Py_IS_TYPE(b, &FastIPv6NetType)) {
        FastIPv6NetObject *nb = (FastIPv6NetObject *)b;
        bnet = nb->net; bmask = nb->mask; bplen = nb->plen;
        sb = nb->scope_id;
    } else {
        if (parse_v6_net_like(b, &bnet, &bmask, &bplen, &sb_owned, &is_v4) != 0) {
            Py_RETURN_NOTIMPLEMENTED;
        }
        if (is_v4) {
            if (op == Py_EQ) Py_RETURN_FALSE;
            if (op == Py_NE) Py_RETURN_TRUE;
            PyErr_Format(PyExc_TypeError, "%R and %R are not of the same version", a, b);
            return NULL;
        }
        sb = sb_owned;
    }

    int c = u128_cmp(na->net, bnet);
    if (c == 0) c = u128_cmp(na->mask, bmask);
    if (c != 0) {
        Py_XDECREF(sb_owned);
        switch (op) {
            case Py_EQ: Py_RETURN_FALSE;
            case Py_NE: Py_RETURN_TRUE;
            case Py_LT: return PyBool_FromLong(c < 0);
            case Py_LE: return PyBool_FromLong(c <= 0);
            case Py_GT: return PyBool_FromLong(c > 0);
            case Py_GE: return PyBool_FromLong(c >= 0);
            default: Py_RETURN_NOTIMPLEMENTED;
        }
    }
    PyObject *sa = na->scope_id;
    int scope_eq;
    if (sa == sb) {
        scope_eq = 1;
    } else if (sa == NULL || sb == NULL) {
        scope_eq = 0;
    } else {
        scope_eq = PyObject_RichCompareBool(sa, sb, Py_EQ);
        if (scope_eq < 0) { Py_XDECREF(sb_owned); return NULL; }
    }
    Py_XDECREF(sb_owned);
    switch (op) {
        case Py_EQ: return PyBool_FromLong(scope_eq);
        case Py_NE: return PyBool_FromLong(!scope_eq);
        case Py_LT: Py_RETURN_FALSE;
        case Py_LE: return PyBool_FromLong(scope_eq);
        case Py_GT: return PyBool_FromLong(!scope_eq);
        case Py_GE: Py_RETURN_TRUE;
        default: Py_RETURN_NOTIMPLEMENTED;
    }
}

static int net6_contains(FastIPv6NetObject *self, PyObject *item) {
    U128 ip = {0ULL, 0ULL};
    if (Py_IS_TYPE(item, &FastIPv6AddrType)) {
        ip = ((FastIPv6AddrObject *)item)->ip;
    } else {
        /* stdlib IPv6Network.__contains__ only matches IPv6Address objects */
        PyObject *ver = PyObject_GetAttrString(item, "version");
        if (!ver) { PyErr_Clear(); return 0; }
        long v = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (v != 6 || PyErr_Occurred()) { PyErr_Clear(); return 0; }
        if (PyObject_HasAttrString(item, "prefixlen")) return 0;
        PyObject *ip_i = PyObject_GetAttrString(item, "_ip");
        if (!ip_i) { PyErr_Clear(); return 0; }
        int rc = u128_from_pylong(ip_i, &ip);
        Py_DECREF(ip_i);
        if (rc != 0) return 0;
    }
    return ((ip.hi & self->mask.hi) == self->net.hi) && ((ip.lo & self->mask.lo) == self->net.lo);
}

static PyObject *net6_overlaps(FastIPv6NetObject *self, PyObject *other) {
    U128 onet = {0ULL, 0ULL}, omask = {0ULL, 0ULL};
    uint8_t oplen = 128;
    int is_v4 = 0;
    if (parse_v6_net_like(other, &onet, &omask, &oplen, NULL, &is_v4) != 0) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv4Network or IPv6Network");
        return NULL;
    }
    if (is_v4) Py_RETURN_FALSE;
    U128 sb = {self->net.hi | ~self->mask.hi, self->net.lo | ~self->mask.lo};
    U128 ob = {onet.hi | ~omask.hi, onet.lo | ~omask.lo};
    int ov = (u128_cmp(self->net, ob) <= 0) && (u128_cmp(onet, sb) <= 0);
    return PyBool_FromLong(ov);
}

static PyObject *net6_subnet_of(FastIPv6NetObject *self, PyObject *other) {
    U128 onet = {0ULL, 0ULL}, omask = {0ULL, 0ULL};
    uint8_t oplen = 128;
    int is_v4 = 0;
    if (parse_v6_net_like(other, &onet, &omask, &oplen, NULL, &is_v4) != 0 || is_v4) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv6Network of the same version");
        return NULL;
    }
    U128 sb = {self->net.hi | ~self->mask.hi, self->net.lo | ~self->mask.lo};
    U128 ob = {onet.hi | ~omask.hi, onet.lo | ~omask.lo};
    return PyBool_FromLong(u128_cmp(onet, self->net) <= 0 && u128_cmp(sb, ob) <= 0);
}

static PyObject *net6_supernet_of(FastIPv6NetObject *self, PyObject *other) {
    U128 onet = {0ULL, 0ULL}, omask = {0ULL, 0ULL};
    uint8_t oplen = 128;
    int is_v4 = 0;
    if (parse_v6_net_like(other, &onet, &omask, &oplen, NULL, &is_v4) != 0 || is_v4) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv6Network of the same version");
        return NULL;
    }
    U128 sb = {self->net.hi | ~self->mask.hi, self->net.lo | ~self->mask.lo};
    U128 ob = {onet.hi | ~omask.hi, onet.lo | ~omask.lo};
    return PyBool_FromLong(u128_cmp(self->net, onet) <= 0 && u128_cmp(ob, sb) <= 0);
}

static PyObject *net6_get_ver(PyObject *o, void *c) { (void)o; (void)c; return PyLong_FromLong(6); }
static PyObject *net6_get_maxp(PyObject *o, void *c) { (void)o; (void)c; return PyLong_FromLong(128); }
static PyObject *net6_get_plen(PyObject *o, void *c) { (void)c; return PyLong_FromLong(((FastIPv6NetObject *)o)->plen); }
static PyObject *net6_get_net_addr(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    return make_addr6_obj_scoped(n->net, n->scope_id);
}
static PyObject *net6_get_bcast_addr(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    U128 bc = {n->net.hi | ~n->mask.hi, n->net.lo | ~n->mask.lo};
    return make_addr6_obj(bc);
}
static PyObject *net6_get_netmask(PyObject *o, void *c) { (void)c; return make_addr6_obj(((FastIPv6NetObject *)o)->mask); }
static PyObject *net6_get_hostmask(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    U128 hm = {~n->mask.hi, ~n->mask.lo};
    return make_addr6_obj(hm);
}
static PyObject *net6_get_num_addrs(PyObject *o, void *c) {
    (void)c;
    int hbits = 128 - (int)((FastIPv6NetObject *)o)->plen;
    PyObject *one = PyLong_FromLong(1);
    PyObject *sh = PyLong_FromLong(hbits);
    if (!one || !sh) { Py_XDECREF(one); Py_XDECREF(sh); return NULL; }
    PyObject *res = PyNumber_Lshift(one, sh);
    Py_DECREF(one); Py_DECREF(sh);
    return res;
}
static PyObject *net6_get_with_prefixlen(PyObject *o, void *c) { (void)c; return net6_str(o); }
static PyObject *net6_get_with_netmask(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    char mbuf[64];
    Py_ssize_t mn = format_ipv6_compressed_buf(n->mask, mbuf);
    return format_net6_scoped_with_suffix(n->net, n->scope_id, 0, mbuf, mn);
}
static PyObject *net6_get_with_hostmask(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    U128 hm = {~n->mask.hi, ~n->mask.lo};
    char hbuf[64];
    Py_ssize_t hn = format_ipv6_compressed_buf(hm, hbuf);
    return format_net6_scoped_with_suffix(n->net, n->scope_id, 0, hbuf, hn);
}
static PyObject *net6_get_exploded(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    char pbuf[4];
    Py_ssize_t pn = append_plen_digits(pbuf, n->plen);
    return format_net6_scoped_with_suffix(n->net, n->scope_id, 1, pbuf, pn);
}
static int net6_is_private(U128 net, U128 bcast) {
    int matched = 0;
    for (int i = 0; i < g_v6_n_priv_nets; i++) {
        if (u128_in_rule(net, &g_v6_priv_nets[i]) &&
            u128_in_rule(bcast, &g_v6_priv_nets[i])) {
            matched = 1;
            break;
        }
    }
    if (!matched) return 0;
    for (int i = 0; i < g_v6_n_priv_exc; i++) {
        if (u128_in_rule(net, &g_v6_priv_exc[i]) ||
            u128_in_rule(bcast, &g_v6_priv_exc[i])) {
            return 0;
        }
    }
    return 1;
}
static PyObject *net6_get_priv(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    U128 bc = {n->net.hi | ~n->mask.hi, n->net.lo | ~n->mask.lo};
    return PyBool_FromLong(net6_is_private(n->net, bc));
}
static PyObject *net6_get_glob(PyObject *o, void *c) {
    (void)c;
    FastIPv6NetObject *n = (FastIPv6NetObject *)o;
    U128 bc = {n->net.hi | ~n->mask.hi, n->net.lo | ~n->mask.lo};
    return PyBool_FromLong(!net6_is_private(n->net, bc));
}

static PySequenceMethods net6_as_sequence = {
    .sq_contains = (objobjproc)net6_contains,
};

static PyMethodDef net6_methods[] = {
    {"overlaps", (PyCFunction)net6_overlaps, METH_O, NULL},
    {"subnet_of", (PyCFunction)net6_subnet_of, METH_O, NULL},
    {"supernet_of", (PyCFunction)net6_supernet_of, METH_O, NULL},
    {NULL, NULL, 0, NULL}
};

static PyGetSetDef net6_getset[] = {
    {"version", net6_get_ver, NULL, NULL, NULL},
    {"max_prefixlen", net6_get_maxp, NULL, NULL, NULL},
    {"prefixlen", net6_get_plen, NULL, NULL, NULL},
    {"num_addresses", net6_get_num_addrs, NULL, NULL, NULL},
    {"network_address", net6_get_net_addr, NULL, NULL, NULL},
    {"broadcast_address", net6_get_bcast_addr, NULL, NULL, NULL},
    {"netmask", net6_get_netmask, NULL, NULL, NULL},
    {"hostmask", net6_get_hostmask, NULL, NULL, NULL},
    {"with_prefixlen", net6_get_with_prefixlen, NULL, NULL, NULL},
    {"compressed", net6_get_with_prefixlen, NULL, NULL, NULL},
    {"exploded", net6_get_exploded, NULL, NULL, NULL},
    {"with_netmask", net6_get_with_netmask, NULL, NULL, NULL},
    {"with_hostmask", net6_get_with_hostmask, NULL, NULL, NULL},
    {"is_private", net6_get_priv, NULL, NULL, NULL},
    {"is_global", net6_get_glob, NULL, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}
};

static PyTypeObject FastIPv6NetType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fast_ipaddress.IPv6Network",
    .tp_basicsize = sizeof(FastIPv6NetObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)net6_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Zero-copy CPython C-API IPv6Network",
    .tp_new = net6_new,
    .tp_repr = net6_repr,
    .tp_str = net6_str,
    .tp_hash = net6_hash,
    .tp_richcompare = net6_richcmp,
    .tp_as_sequence = &net6_as_sequence,
    .tp_methods = net6_methods,
    .tp_getset = net6_getset,
};

/* =========================================================================
 * DIR-16 L1 + Waldvogel-Varghese Binary Search on Prefix Lengths O(log K)
 * IPv6 Longest-Prefix-Match Table (IPv6PrefixTable)
 * ========================================================================= */

typedef struct {
    uint64_t hi;
    uint64_t lo;
    int32_t bmp;       /* Best matching rule index (or -1 if pure marker with no /17+ ancestor) */
    uint8_t state;     /* 0=empty, 1=real_or_marker_leaf, 2=has_longer_subtree */
    uint8_t _pad[3];
} V6HashSlot;

typedef struct {
    V6HashSlot *slots;
    uint32_t mask; /* cap - 1, power of 2; 0 when slots == NULL */
    uint8_t plen;
} V6LenHashTable;

typedef struct {
    U128 net;
    uint8_t plen;
    int32_t orig_idx;
} RawV6PrefixRule;

typedef struct {
    PyObject_HEAD
    Py_ssize_t n_rules;
    Py_ssize_t n_fine;
    PyObject **values;
    int32_t *default_l1;       /* 65536 entries for /0../16 (256 KB), NULL if empty */
    uint64_t *has_fine_bits;   /* 1024 uint64_t = 8 KB L1-resident bitset of active top16s */
    int n_levels;              /* K distinct active prefix lengths > 16 (sorted ascending) */
    V6LenHashTable *levels;    /* K open-addressed hash tables with binary-search markers */
    PyObject *weakreflist;
} FastIPv6PrefixTableObject;

static inline uint64_t v6_hash_u128(uint64_t hi, uint64_t lo) {
    uint64_t h = hi ^ (lo * 0x9E3779B97F4A7C15ULL);
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    return h;
}

static inline const V6HashSlot *v6_ht_find(const V6LenHashTable *ht, uint64_t hi, uint64_t lo) {
    uint32_t m = ht->mask;
    uint32_t idx = (uint32_t)v6_hash_u128(hi, lo) & m;
    const V6HashSlot *slots = ht->slots;
    for (;;) {
        const V6HashSlot *sl = &slots[idx];
        if (sl->state == 0U) return NULL;
        if (sl->hi == hi && sl->lo == lo) return sl;
        idx = (idx + 1U) & m;
    }
}

static void v6_ht_upsert(V6LenHashTable *ht, uint64_t hi, uint64_t lo, int32_t bmp, int is_real, int has_longer) {
    uint32_t m = ht->mask;
    uint32_t idx = (uint32_t)v6_hash_u128(hi, lo) & m;
    V6HashSlot *slots = ht->slots;
    for (;;) {
        V6HashSlot *sl = &slots[idx];
        if (sl->state == 0U) {
            sl->hi = hi;
            sl->lo = lo;
            sl->bmp = bmp;
            sl->state = has_longer ? 2U : 1U;
            return;
        }
        if (sl->hi == hi && sl->lo == lo) {
            if (is_real && sl->bmp < 0) {
                sl->bmp = bmp;
            }
            /* Note: for duplicate real rules at same plen, first-rule-wins -> keep existing bmp >= 0 */
            if (has_longer) sl->state = 2U;
            return;
        }
        idx = (idx + 1U) & m;
    }
}

static void v6ptable_clear_internal(FastIPv6PrefixTableObject *self) {
    PyObject **vals = self->values;
    Py_ssize_t n = self->n_rules;
    int32_t *def_l1 = self->default_l1;
    uint64_t *fbits = self->has_fine_bits;
    V6LenHashTable *levels = self->levels;
    int n_levels = self->n_levels;

    self->values = NULL;
    self->default_l1 = NULL;
    self->has_fine_bits = NULL;
    self->levels = NULL;
    self->n_rules = 0;
    self->n_fine = 0;
    self->n_levels = 0;

    if (vals != NULL) {
        for (Py_ssize_t i = 0; i < n; i++) {
            Py_XDECREF(vals[i]);
        }
        PyMem_Free(vals);
    }
    if (def_l1 != NULL) {
        PyMem_Free(def_l1);
    }
    if (fbits != NULL) {
        PyMem_Free(fbits);
    }
    if (levels != NULL) {
        for (int lv = 0; lv < n_levels; lv++) {
            if (levels[lv].slots != NULL) {
                PyMem_Free(levels[lv].slots);
            }
        }
        PyMem_Free(levels);
    }
}

static inline int32_t v6ptable_lookup_u128(const FastIPv6PrefixTableObject *self, U128 ip) {
    if (self->default_l1 == NULL) return -1;
    uint32_t top16 = (uint32_t)(ip.hi >> 48);
    int32_t best = self->default_l1[top16];
    if (self->n_levels == 0) return best;
    if ((self->has_fine_bits[top16 >> 6] & (1ULL << (top16 & 63U))) == 0ULL) {
        return best;
    }
    int lo = 0;
    int hi = self->n_levels - 1;
    const V6LenHashTable *levels = self->levels;
    while (lo <= hi) {
        int mid = (lo + hi) >> 1;
        const V6LenHashTable *ht = &levels[mid];
        uint8_t plen = ht->plen;
        const V6HashSlot *sl = v6_ht_find(ht, ip.hi & g_v6_mask_hi[plen], ip.lo & g_v6_mask_lo[plen]);
        if (sl != NULL) {
            if (sl->bmp >= 0) best = sl->bmp;
            if (sl->state == 2U) {
                lo = mid + 1;
            } else {
                break;
            }
        } else {
            hi = mid - 1;
        }
    }
    return best;
}

static int cmp_raw_v6_coarse(const void *pa, const void *pb) {
    const RawV6PrefixRule *a = (const RawV6PrefixRule *)pa;
    const RawV6PrefixRule *b = (const RawV6PrefixRule *)pb;
    if (a->plen != b->plen) return (a->plen < b->plen) ? -1 : 1;
    /* Descending orig_idx so lower orig_idx writes last (first-rule-wins) */
    return (a->orig_idx > b->orig_idx) ? -1 : (a->orig_idx < b->orig_idx ? 1 : 0);
}

static int v6ptable_build_from_raw(
    FastIPv6PrefixTableObject *self,
    RawV6PrefixRule *raw,
    PyObject **vals,
    Py_ssize_t n_rules
) {
    v6ptable_clear_internal(self);
    if (n_rules == 0) {
        PyMem_Free(vals);
        return 0;
    }
    int32_t *def_l1 = (int32_t *)PyMem_Malloc(65536 * sizeof(int32_t));
    if (!def_l1) {
        for (Py_ssize_t i = 0; i < n_rules; i++) Py_XDECREF(vals[i]);
        PyMem_Free(vals);
        PyErr_NoMemory();
        return -1;
    }
    for (int i = 0; i < 65536; i++) def_l1[i] = -1;

    Py_ssize_t n_coarse = 0, n_fine = 0;
    Py_ssize_t len_counts[129];
    memset(len_counts, 0, sizeof(len_counts));
    for (Py_ssize_t i = 0; i < n_rules; i++) {
        if (raw[i].plen <= 16) n_coarse++;
        else {
            n_fine++;
            len_counts[raw[i].plen]++;
        }
    }

    if (n_coarse > 0) {
        RawV6PrefixRule *coarse = (RawV6PrefixRule *)PyMem_Malloc((size_t)n_coarse * sizeof(RawV6PrefixRule));
        if (!coarse) {
            PyMem_Free(def_l1);
            for (Py_ssize_t i = 0; i < n_rules; i++) Py_XDECREF(vals[i]);
            PyMem_Free(vals);
            PyErr_NoMemory();
            return -1;
        }
        Py_ssize_t ci = 0;
        for (Py_ssize_t i = 0; i < n_rules; i++) {
            if (raw[i].plen <= 16) coarse[ci++] = raw[i];
        }
        qsort(coarse, (size_t)n_coarse, sizeof(RawV6PrefixRule), cmp_raw_v6_coarse);
        for (Py_ssize_t i = 0; i < n_coarse; i++) {
            uint32_t start = (uint32_t)(coarse[i].net.hi >> 48);
            uint32_t span = 1U << (16 - coarse[i].plen);
            int32_t oid = coarse[i].orig_idx;
            for (uint32_t k = 0; k < span; k++) {
                def_l1[start + k] = oid;
            }
        }
        PyMem_Free(coarse);
    }

    self->values = vals;
    self->n_rules = n_rules;
    self->default_l1 = def_l1;
    self->n_fine = n_fine;

    if (n_fine == 0) {
        return 0;
    }

    uint64_t *fine_bits = (uint64_t *)PyMem_Calloc(1024, sizeof(uint64_t));
    if (!fine_bits) {
        v6ptable_clear_internal(self);
        PyErr_NoMemory();
        return -1;
    }
    self->has_fine_bits = fine_bits;

    /* Collect K distinct active prefix lengths > 16 in ascending order */
    int plen_to_lv[129];
    uint8_t lv_plens[112];
    int K = 0;
    for (int p = 0; p <= 128; p++) plen_to_lv[p] = -1;
    for (int p = 17; p <= 128; p++) {
        if (len_counts[p] > 0) {
            plen_to_lv[p] = K;
            lv_plens[K] = (uint8_t)p;
            K++;
        }
    }

    /* Count worst-case entries (real rules + markers) per level */
    Py_ssize_t level_entries[112];
    memset(level_entries, 0, sizeof(level_entries));
    for (int lv = 0; lv < K; lv++) {
        Py_ssize_t cnt = len_counts[lv_plens[lv]];
        level_entries[lv] += cnt;
        int lo = 0, hi = K - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >> 1;
            if (lv == mid) break;
            if (lv > mid) {
                level_entries[mid] += cnt;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
    }

    V6LenHashTable *levels = (V6LenHashTable *)PyMem_Calloc((size_t)K, sizeof(V6LenHashTable));
    if (!levels) {
        v6ptable_clear_internal(self);
        PyErr_NoMemory();
        return -1;
    }
    self->levels = levels;
    self->n_levels = K;

    for (int lv = 0; lv < K; lv++) {
        uint64_t need = (uint64_t)level_entries[lv] * 2ULL + 1ULL;
        uint64_t cap = 4ULL;
        while (cap < need) cap <<= 1;
        if (cap > 0x40000000ULL) {
            v6ptable_clear_internal(self);
            PyErr_NoMemory();
            return -1;
        }
        V6HashSlot *slots = (V6HashSlot *)PyMem_Calloc((size_t)cap, sizeof(V6HashSlot));
        if (!slots) {
            v6ptable_clear_internal(self);
            PyErr_NoMemory();
            return -1;
        }
        for (uint64_t k = 0; k < cap; k++) slots[k].bmp = -1;
        levels[lv].slots = slots;
        levels[lv].mask = (uint32_t)(cap - 1ULL);
        levels[lv].plen = lv_plens[lv];
    }

    /* Pass 1: insert all real rules into their own level (preserving first-rule-wins) */
    for (Py_ssize_t i = 0; i < n_rules; i++) {
        uint8_t p = raw[i].plen;
        if (p <= 16) continue;
        uint32_t t16 = (uint32_t)(raw[i].net.hi >> 48);
        fine_bits[t16 >> 6] |= (1ULL << (t16 & 63U));
        int lv = plen_to_lv[p];
        v6_ht_upsert(&levels[lv], raw[i].net.hi, raw[i].net.lo, raw[i].orig_idx, 1, 0);
    }

    /* Pass 2: insert Waldvogel binary-search markers for all rules going RIGHT from mid */
    for (Py_ssize_t i = 0; i < n_rules; i++) {
        uint8_t p = raw[i].plen;
        if (p <= 16) continue;
        int lv = plen_to_lv[p];
        int lo = 0, hi = K - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >> 1;
            if (lv == mid) break;
            if (lv > mid) {
                uint8_t mp = levels[mid].plen;
                uint64_t mhi = raw[i].net.hi & g_v6_mask_hi[mp];
                uint64_t mlo = raw[i].net.lo & g_v6_mask_lo[mp];
                /* Only compute ancestor bmp if this marker slot doesn't already exist */
                const V6HashSlot *ex = v6_ht_find(&levels[mid], mhi, mlo);
                if (ex != NULL) {
                    if (ex->state != 2U) {
                        v6_ht_upsert(&levels[mid], mhi, mlo, -1, 0, 1);
                    }
                } else {
                    /* Find longest real ancestor strictly shorter than mid (within >16) */
                    int32_t anc_bmp = -1;
                    for (int alv = mid - 1; alv >= 0; alv--) {
                        uint8_t ap = levels[alv].plen;
                        const V6HashSlot *asl = v6_ht_find(
                            &levels[alv],
                            mhi & g_v6_mask_hi[ap],
                            mlo & g_v6_mask_lo[ap]
                        );
                        if (asl != NULL && asl->bmp >= 0) {
                            anc_bmp = asl->bmp;
                            break;
                        }
                    }
                    v6_ht_upsert(&levels[mid], mhi, mlo, anc_bmp, 0, 1);
                }
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
    }
    return 0;
}

static int v6ptable_load_iterable(FastIPv6PrefixTableObject *self, PyObject *rules, int strict, int force_items) {
    if (PyUnicode_Check(rules) || PyBytes_Check(rules)) {
        PyErr_SetString(PyExc_TypeError, "IPv6PrefixTable expects a dict or iterable of CIDR strings, not a single str/bytes");
        return -1;
    }
    PyObject *it = NULL;
    int is_pairs = force_items;
    if (!force_items && PyMapping_Check(rules) && !PySequence_Check(rules)) {
        PyObject *items_obj = PyMapping_Items(rules);
        if (!items_obj) return -1;
        it = PyObject_GetIter(items_obj);
        Py_DECREF(items_obj);
        is_pairs = 1;
    } else if (!force_items && PyDict_Check(rules)) {
        PyObject *items_obj = PyDict_Items(rules);
        if (!items_obj) return -1;
        it = PyObject_GetIter(items_obj);
        Py_DECREF(items_obj);
        is_pairs = 1;
    } else {
        it = PyObject_GetIter(rules);
    }
    if (!it) return -1;

    Py_ssize_t cap = 64, n = 0;
    RawV6PrefixRule *raw = (RawV6PrefixRule *)PyMem_Malloc((size_t)cap * sizeof(RawV6PrefixRule));
    PyObject **vals = (PyObject **)PyMem_Malloc((size_t)cap * sizeof(PyObject *));
    if (!raw || !vals) {
        PyMem_Free(raw); PyMem_Free(vals); Py_DECREF(it);
        PyErr_NoMemory();
        return -1;
    }

    PyObject *item = NULL;
    while ((item = PyIter_Next(it)) != NULL) {
        PyObject *cidr_obj = item;
        PyObject *val_obj = NULL;
        PyObject *fast_pair = NULL;
        if (is_pairs) {
            fast_pair = PySequence_Fast(item, "Expected (cidr, value) 2-tuple");
            if (!fast_pair || PySequence_Fast_GET_SIZE(fast_pair) != 2) {
                Py_XDECREF(fast_pair);
                Py_DECREF(item);
                if (!PyErr_Occurred()) {
                    PyErr_SetString(PyExc_ValueError, "Each rule item must be a (cidr, value) pair");
                }
                goto fail;
            }
            cidr_obj = PySequence_Fast_GET_ITEM(fast_pair, 0);
            val_obj = PySequence_Fast_GET_ITEM(fast_pair, 1);
            Py_INCREF(val_obj);
        }
        U128 net = {0ULL, 0ULL}, mask = {0ULL, 0ULL};
        uint8_t plen = 128;
        if (parse_network6_obj(cidr_obj, strict, &net, &mask, &plen) != 0) {
            Py_XDECREF(val_obj);
            Py_XDECREF(fast_pair);
            Py_DECREF(item);
            goto fail;
        }
        if (!is_pairs) {
            val_obj = format_cidr6_str(net, plen);
            if (!val_obj) {
                Py_DECREF(item);
                goto fail;
            }
        }
        Py_XDECREF(fast_pair);
        Py_DECREF(item);

        if (n >= 0x7FFFFFFF) {
            Py_DECREF(val_obj);
            PyErr_SetString(PyExc_OverflowError, "IPv6PrefixTable supports at most 2^31-1 rules");
            goto fail;
        }
        if (n == cap) {
            Py_ssize_t ncap = cap * 2;
            RawV6PrefixRule *nraw = (RawV6PrefixRule *)PyMem_Realloc(raw, (size_t)ncap * sizeof(RawV6PrefixRule));
            if (!nraw) { Py_DECREF(val_obj); PyErr_NoMemory(); goto fail; }
            raw = nraw;
            PyObject **nvals = (PyObject **)PyMem_Realloc(vals, (size_t)ncap * sizeof(PyObject *));
            if (!nvals) { Py_DECREF(val_obj); PyErr_NoMemory(); goto fail; }
            vals = nvals;
            cap = ncap;
        }
        raw[n].net = net;
        raw[n].plen = plen;
        raw[n].orig_idx = (int32_t)n;
        vals[n] = val_obj;
        n++;
    }
    Py_DECREF(it);
    if (PyErr_Occurred()) goto fail_no_it;

    int rc = v6ptable_build_from_raw(self, raw, vals, n);
    PyMem_Free(raw);
    return rc;

fail:
    Py_DECREF(it);
fail_no_it:
    for (Py_ssize_t i = 0; i < n; i++) Py_XDECREF(vals[i]);
    PyMem_Free(vals);
    PyMem_Free(raw);
    return -1;
}

static int v6ptable_init(FastIPv6PrefixTableObject *self, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"rules", "strict", NULL};
    PyObject *rules = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "|Op:IPv6PrefixTable", kwlist, &rules, &strict)) {
        return -1;
    }
    if (rules == NULL) {
        v6ptable_clear_internal(self);
        return 0;
    }
    return v6ptable_load_iterable(self, rules, strict, 0);
}

static PyObject *v6ptable_from_items(PyObject *cls, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"items", "strict", NULL};
    PyObject *items = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:from_items", kwlist, &items, &strict)) {
        return NULL;
    }
    PyTypeObject *tp = (PyTypeObject *)cls;
    FastIPv6PrefixTableObject *obj = (FastIPv6PrefixTableObject *)tp->tp_alloc(tp, 0);
    if (!obj) return NULL;
    if (v6ptable_load_iterable(obj, items, strict, 1) != 0) {
        Py_DECREF(obj);
        return NULL;
    }
    return (PyObject *)obj;
}

static int v6ptable_traverse(FastIPv6PrefixTableObject *self, visitproc visit, void *arg) {
    if (self->values != NULL) {
        for (Py_ssize_t i = 0; i < self->n_rules; i++) {
            Py_VISIT(self->values[i]);
        }
    }
    return 0;
}

static int v6ptable_clear(FastIPv6PrefixTableObject *self) {
    v6ptable_clear_internal(self);
    return 0;
}

static void v6ptable_dealloc(FastIPv6PrefixTableObject *self) {
    PyObject_GC_UnTrack(self);
    if (self->weakreflist != NULL) {
        PyObject_ClearWeakRefs((PyObject *)self);
    }
    v6ptable_clear_internal(self);
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static Py_ssize_t v6ptable_len(FastIPv6PrefixTableObject *self) {
    return self->n_rules;
}

static int v6ptable_contains(FastIPv6PrefixTableObject *self, PyObject *key) {
    U128 ip = {0ULL, 0ULL};
    if (fast_coerce_addr6_u128(key, &ip) != 0) {
        PyErr_Clear();
        return 0;
    }
    return v6ptable_lookup_u128(self, ip) >= 0 ? 1 : 0;
}

static PyObject *v6ptable_subscript(FastIPv6PrefixTableObject *self, PyObject *key) {
    U128 ip = {0ULL, 0ULL};
    if (fast_coerce_addr6_u128(key, &ip) != 0) return NULL;
    int32_t idx = v6ptable_lookup_u128(self, ip);
    if (idx < 0) {
        PyErr_SetObject(PyExc_KeyError, key);
        return NULL;
    }
    PyObject *val = self->values[idx];
    Py_INCREF(val);
    return val;
}

static PyObject *v6ptable_lookup_fast(FastIPv6PrefixTableObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs < 1 || nargs > 2) {
        PyErr_SetString(PyExc_TypeError, "lookup() takes 1 or 2 positional arguments");
        return NULL;
    }
    PyObject *def = (nargs == 2) ? args[1] : Py_None;
    U128 ip = {0ULL, 0ULL};
    if (fast_coerce_addr6_u128(args[0], &ip) != 0) return NULL;
    int32_t idx = v6ptable_lookup_u128(self, ip);
    PyObject *res = (idx >= 0) ? self->values[idx] : def;
    Py_INCREF(res);
    return res;
}

static PyObject *v6ptable_lookup_index(FastIPv6PrefixTableObject *self, PyObject *arg) {
    U128 ip = {0ULL, 0ULL};
    if (fast_coerce_addr6_u128(arg, &ip) != 0) return NULL;
    return PyLong_FromLong((long)v6ptable_lookup_u128(self, ip));
}

static PyObject *v6ptable_batch_lookup(FastIPv6PrefixTableObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs < 1 || nargs > 2) {
        PyErr_SetString(PyExc_TypeError, "batch_lookup() takes 1 or 2 positional arguments");
        return NULL;
    }
    PyObject *def = (nargs == 2) ? args[1] : Py_None;
    PyObject *fast = PySequence_Fast(args[0], "Expected sequence of IPv6 addresses");
    if (!fast) return NULL;
    Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject **items = PySequence_Fast_ITEMS(fast);
    PyObject *out = PyList_New(n);
    if (!out) { Py_DECREF(fast); return NULL; }
    for (Py_ssize_t i = 0; i < n; i++) {
        U128 ip = {0ULL, 0ULL};
        if (fast_coerce_addr6_u128(items[i], &ip) != 0) {
            Py_DECREF(out); Py_DECREF(fast);
            return NULL;
        }
        int32_t idx = v6ptable_lookup_u128(self, ip);
        PyObject *res = (idx >= 0) ? self->values[idx] : def;
        Py_INCREF(res);
        PyList_SET_ITEM(out, i, res);
    }
    Py_DECREF(fast);
    return out;
}

static PyObject *v6ptable_batch_lookup_indices(FastIPv6PrefixTableObject *self, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"ips", "ignore_invalid", NULL};
    PyObject *seq = NULL;
    int ignore_invalid = 0;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:batch_lookup_indices", kwlist, &seq, &ignore_invalid)) {
        return NULL;
    }
    PyObject *fast = PySequence_Fast(seq, "Expected sequence of IPv6 addresses");
    if (!fast) return NULL;
    Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject **items = PySequence_Fast_ITEMS(fast);
    PyObject *out = PyList_New(n);
    if (!out) { Py_DECREF(fast); return NULL; }
    for (Py_ssize_t i = 0; i < n; i++) {
        U128 ip = {0ULL, 0ULL};
        int32_t idx = -1;
        if (fast_coerce_addr6_u128(items[i], &ip) != 0) {
            if (!ignore_invalid) {
                Py_DECREF(out); Py_DECREF(fast);
                return NULL;
            }
            PyErr_Clear();
            idx = -1;
        } else {
            idx = v6ptable_lookup_u128(self, ip);
        }
        PyObject *num = PyLong_FromLong((long)idx);
        if (!num) { Py_DECREF(out); Py_DECREF(fast); return NULL; }
        PyList_SET_ITEM(out, i, num);
    }
    Py_DECREF(fast);
    return out;
}

static PyObject *v6ptable_get_rule_count(FastIPv6PrefixTableObject *self, void *closure) {
    (void)closure;
    return PyLong_FromSsize_t(self->n_rules);
}

static PyObject *v6ptable_get_fine_rule_count(FastIPv6PrefixTableObject *self, void *closure) {
    (void)closure;
    return PyLong_FromSsize_t(self->n_fine);
}

static PyObject *v6ptable_repr(FastIPv6PrefixTableObject *self) {
    return PyUnicode_FromFormat("IPv6PrefixTable(rules=%zd, fine_rules=%zd)", self->n_rules, self->n_fine);
}

static PySequenceMethods v6ptable_as_sequence = {
    .sq_length = (lenfunc)v6ptable_len,
    .sq_contains = (objobjproc)v6ptable_contains,
};

static PyMappingMethods v6ptable_as_mapping = {
    .mp_length = (lenfunc)v6ptable_len,
    .mp_subscript = (binaryfunc)v6ptable_subscript,
};

static PyGetSetDef v6ptable_getset[] = {
    {"rule_count", (getter)v6ptable_get_rule_count, NULL, NULL, NULL},
    {"fine_rule_count", (getter)v6ptable_get_fine_rule_count, NULL, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}
};

static PyMethodDef v6ptable_methods[] = {
    {"from_items", (PyCFunction)v6ptable_from_items, METH_VARARGS | METH_KEYWORDS | METH_CLASS, NULL},
    {"lookup", (PyCFunction)v6ptable_lookup_fast, METH_FASTCALL, NULL},
    {"get", (PyCFunction)v6ptable_lookup_fast, METH_FASTCALL, NULL},
    {"lookup_index", (PyCFunction)v6ptable_lookup_index, METH_O, NULL},
    {"batch_lookup", (PyCFunction)v6ptable_batch_lookup, METH_FASTCALL, NULL},
    {"batch_lookup_indices", (PyCFunction)v6ptable_batch_lookup_indices, METH_VARARGS | METH_KEYWORDS, NULL},
    {NULL, NULL, 0, NULL}
};

static PyTypeObject FastIPv6PrefixTableType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fast_ipaddress.IPv6PrefixTable",
    .tp_basicsize = sizeof(FastIPv6PrefixTableObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)v6ptable_dealloc,
    .tp_repr = (reprfunc)v6ptable_repr,
    .tp_as_sequence = &v6ptable_as_sequence,
    .tp_as_mapping = &v6ptable_as_mapping,
    .tp_flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC,
    .tp_doc = "DIR-16 + 112-bit length-bitset O(1) IPv6 Longest-Prefix-Match routing table",
    .tp_traverse = (traverseproc)v6ptable_traverse,
    .tp_clear = (inquiry)v6ptable_clear,
    .tp_weaklistoffset = offsetof(FastIPv6PrefixTableObject, weakreflist),
    .tp_methods = v6ptable_methods,
    .tp_getset = v6ptable_getset,
    .tp_init = (initproc)v6ptable_init,
    .tp_new = PyType_GenericNew,
};

static PyObject *mod_is_ipv6_address(PyObject *self, PyObject *arg) {
    (void)self;
    if (!PyUnicode_Check(arg)) Py_RETURN_FALSE;
    U128 ip = {0ULL, 0ULL};
    if (parse_ipv6_unicode(arg, &ip, NULL) == 0) Py_RETURN_TRUE;
    if (PyErr_Occurred()) PyErr_Clear();
    Py_RETURN_FALSE;
}

static int load_net6_pair(PyObject *net_obj, CIDR6Rule *rule) {
    PyObject *na = PyObject_GetAttrString(net_obj, "network_address");
    PyObject *nm = PyObject_GetAttrString(net_obj, "netmask");
    if (!na || !nm) { Py_XDECREF(na); Py_XDECREF(nm); return -1; }
    PyObject *na_i = PyObject_GetAttrString(na, "_ip");
    PyObject *nm_i = PyObject_GetAttrString(nm, "_ip");
    Py_DECREF(na); Py_DECREF(nm);
    if (!na_i || !nm_i) { Py_XDECREF(na_i); Py_XDECREF(nm_i); return -1; }
    int rc1 = u128_from_pylong(na_i, &rule->net);
    int rc2 = u128_from_pylong(nm_i, &rule->mask);
    Py_DECREF(na_i); Py_DECREF(nm_i);
    return (rc1 == 0 && rc2 == 0) ? 0 : -1;
}

static int init_v6_constants_from_stdlib(void) {
    init_v6_masks();
    PyObject *mod = PyImport_ImportModule("ipaddress");
    if (!mod) return -1;

    /* Probe active interpreter IPv6 semantics (Python 3.10..3.15 zero-divergence) */
    PyObject *v6addr_cls = PyObject_GetAttrString(mod, "IPv6Address");
    if (v6addr_cls) {
        PyObject *p0_arg = PyUnicode_FromString("::");
        if (p0_arg) {
            PyObject *p0 = PyObject_CallOneArg(v6addr_cls, p0_arg);
            Py_DECREF(p0_arg);
            if (p0) {
                Py_hash_t hp0 = PyObject_Hash(p0);
                Py_DECREF(p0);
                if (hp0 != -1) {
                    PyObject *z = PyLong_FromLong(0);
                    Py_hash_t hz = z ? PyObject_Hash(z) : -1;
                    Py_XDECREF(z);
                    g_v6_addr_hash_is_tuple = (hp0 == hz) ? 0 : 1;
                } else {
                    PyErr_Clear();
                }
            } else {
                PyErr_Clear();
            }
        }
        int pub_is_priv = -1, priv_is_priv = -1;
        PyObject *pm_arg = PyUnicode_FromString("::ffff:8.8.8.8");
        if (pm_arg) {
            PyObject *pm = PyObject_CallOneArg(v6addr_cls, pm_arg);
            Py_DECREF(pm_arg);
            if (pm) {
                PyObject *pm_s = PyObject_Str(pm);
                if (pm_s) {
                    const char *ps = PyUnicode_AsUTF8(pm_s);
                    if (ps && strchr(ps, '.') != NULL) g_v6_fmt_ipv4_mapped = 1;
                    Py_DECREF(pm_s);
                } else {
                    PyErr_Clear();
                }
                PyObject *pm_priv = PyObject_GetAttrString(pm, "is_private");
                if (pm_priv) {
                    pub_is_priv = PyObject_IsTrue(pm_priv);
                    Py_DECREF(pm_priv);
                } else {
                    PyErr_Clear();
                }
                Py_DECREF(pm);
            } else {
                PyErr_Clear();
            }
        }
        PyObject *p10_arg = PyUnicode_FromString("::ffff:10.0.0.1");
        if (p10_arg) {
            PyObject *p10 = PyObject_CallOneArg(v6addr_cls, p10_arg);
            Py_DECREF(p10_arg);
            if (p10) {
                PyObject *p10_priv = PyObject_GetAttrString(p10, "is_private");
                if (p10_priv) {
                    priv_is_priv = PyObject_IsTrue(p10_priv);
                    Py_DECREF(p10_priv);
                } else {
                    PyErr_Clear();
                }
                Py_DECREF(p10);
            } else {
                PyErr_Clear();
            }
        }
        g_v6_v4mapped_priv_delegates = (priv_is_priv == 1 && pub_is_priv == 0) ? 1 : 0;

        PyObject *pcg_arg = PyUnicode_FromString("::ffff:100.64.0.1");
        if (pcg_arg) {
            PyObject *pcg = PyObject_CallOneArg(v6addr_cls, pcg_arg);
            Py_DECREF(pcg_arg);
            if (pcg) {
                PyObject *pcg_g = PyObject_GetAttrString(pcg, "is_global");
                if (pcg_g) {
                    g_v6_v4mapped_glob_delegates = (PyObject_IsTrue(pcg_g) == 0) ? 1 : 0;
                    Py_DECREF(pcg_g);
                } else {
                    PyErr_Clear();
                }
                Py_DECREF(pcg);
            } else {
                PyErr_Clear();
            }
        }

        PyObject *plb_arg = PyUnicode_FromString("::ffff:127.0.0.1");
        if (plb_arg) {
            PyObject *plb = PyObject_CallOneArg(v6addr_cls, plb_arg);
            Py_DECREF(plb_arg);
            if (plb) {
                PyObject *plb_v = PyObject_GetAttrString(plb, "is_loopback");
                if (plb_v) {
                    g_v6_v4mapped_prop_delegates = (PyObject_IsTrue(plb_v) == 1) ? 1 : 0;
                    Py_DECREF(plb_v);
                } else {
                    PyErr_Clear();
                }
                Py_DECREF(plb);
            } else {
                PyErr_Clear();
            }
        }
        Py_DECREF(v6addr_cls);
    } else {
        PyErr_Clear();
    }

    PyObject *v6net_cls = PyObject_GetAttrString(mod, "IPv6Network");
    if (v6net_cls) {
        PyObject *pn_arg = PyUnicode_FromString("::/0");
        if (pn_arg) {
            PyObject *pn = PyObject_CallOneArg(v6net_cls, pn_arg);
            Py_DECREF(pn_arg);
            if (pn) {
                Py_hash_t hpn = PyObject_Hash(pn);
                Py_DECREF(pn);
                if (hpn != -1) {
                    g_v6_net_hash_is_tuple = (hpn == 0) ? 0 : 1;
                } else {
                    PyErr_Clear();
                }
            } else {
                PyErr_Clear();
            }
        }
        Py_DECREF(v6net_cls);
    } else {
        PyErr_Clear();
    }

    PyObject *consts = PyObject_GetAttrString(mod, "_IPv6Constants");
    Py_DECREF(mod);
    if (!consts) return -1;

    PyObject *pnets = PyObject_GetAttrString(consts, "_private_networks");
    PyObject *pexc = PyObject_GetAttrString(consts, "_private_networks_exceptions");
    if (!pexc) PyErr_Clear();
    PyObject *rnets = PyObject_GetAttrString(consts, "_reserved_networks");
    if (!rnets) PyErr_Clear();
    PyObject *ll = PyObject_GetAttrString(consts, "_linklocal_network");
    if (!ll) PyErr_Clear();
    PyObject *sl = PyObject_GetAttrString(consts, "_sitelocal_network");
    if (!sl) PyErr_Clear();
    PyObject *mc = PyObject_GetAttrString(consts, "_multicast_network");
    if (!mc) PyErr_Clear();
    Py_DECREF(consts);

    g_v6_n_priv_nets = 0;
    if (pnets) {
        Py_ssize_t np = PySequence_Size(pnets);
        for (Py_ssize_t i = 0; i < np && g_v6_n_priv_nets < 32; i++) {
            PyObject *item = PySequence_GetItem(pnets, i);
            if (!item) continue;
            CIDR6Rule r;
            if (load_net6_pair(item, &r) == 0) g_v6_priv_nets[g_v6_n_priv_nets++] = r;
            Py_DECREF(item);
        }
        Py_DECREF(pnets);
    }
    g_v6_n_priv_exc = 0;
    if (pexc) {
        Py_ssize_t ne = PySequence_Size(pexc);
        for (Py_ssize_t i = 0; i < ne && g_v6_n_priv_exc < 16; i++) {
            PyObject *item = PySequence_GetItem(pexc, i);
            if (!item) continue;
            CIDR6Rule r;
            if (load_net6_pair(item, &r) == 0) g_v6_priv_exc[g_v6_n_priv_exc++] = r;
            Py_DECREF(item);
        }
        Py_DECREF(pexc);
    }
    g_v6_n_res_nets = 0;
    if (rnets) {
        Py_ssize_t nr = PySequence_Size(rnets);
        for (Py_ssize_t i = 0; i < nr && g_v6_n_res_nets < 32; i++) {
            PyObject *item = PySequence_GetItem(rnets, i);
            if (!item) continue;
            CIDR6Rule r;
            if (load_net6_pair(item, &r) == 0) g_v6_res_nets[g_v6_n_res_nets++] = r;
            Py_DECREF(item);
        }
        Py_DECREF(rnets);
    }
    if (ll) { load_net6_pair(ll, &g_v6_linklocal); Py_DECREF(ll); }
    if (sl) { load_net6_pair(sl, &g_v6_sitelocal); Py_DECREF(sl); }
    if (mc) { load_net6_pair(mc, &g_v6_multicast); Py_DECREF(mc); }
    return 0;
}

static PyObject *mod_ip_address_dual(PyObject *self, PyObject *arg) {
    (void)self;
    if (Py_IS_TYPE(arg, &FastIPv4AddrType)) { Py_INCREF(arg); return arg; }
    if (Py_IS_TYPE(arg, &FastIPv6AddrType)) { Py_INCREF(arg); return arg; }
    if (PyUnicode_Check(arg)) {
        int has_colon = 0;
        if (PyUnicode_IS_COMPACT_ASCII(arg)) {
            const char *s = (const char *)PyUnicode_1BYTE_DATA(arg);
            Py_ssize_t len = PyUnicode_GET_LENGTH(arg);
            if (memchr(s, ':', (size_t)len) != NULL) {
                has_colon = 1;
            } else {
                uint32_t ip4 = 0U;
                if (parse_ipv4_ascii(s, len, &ip4) == 0) return make_addr_obj(ip4);
            }
        } else {
            Py_ssize_t ulen = PyUnicode_GET_LENGTH(arg);
            if (PyUnicode_FindChar(arg, ':', 0, ulen, 1) >= 0) {
                has_colon = 1;
            }
        }
        if (has_colon) {
            U128 ip6 = {0ULL, 0ULL};
            PyObject *sc = NULL;
            int rc = parse_ipv6_unicode(arg, &ip6, &sc);
            if (rc == -2) return NULL;
            if (rc == 0) {
                PyObject *res = make_addr6_obj_scoped(ip6, sc);
                Py_XDECREF(sc);
                return res;
            }
        }
        PyErr_Format(PyExc_ValueError, "%R does not appear to be an IPv4 or IPv6 address", arg);
        return NULL;
    }
    if (PyBytes_Check(arg)) {
        Py_ssize_t sz = PyBytes_GET_SIZE(arg);
        if (sz == 4) {
            uint32_t ip4 = 0U;
            if (coerce_addr_u32(arg, &ip4) == 0) return make_addr_obj(ip4);
            return NULL;
        }
        if (sz == 16) {
            U128 ip6 = u128_from_bytes16((const unsigned char *)PyBytes_AS_STRING(arg));
            return make_addr6_obj(ip6);
        }
        PyErr_Format(PyExc_ValueError, "%R does not appear to be an IPv4 or IPv6 address", arg);
        return NULL;
    }
    if (PyLong_Check(arg)) {
        uint32_t ip4 = 0U;
        if (coerce_addr_u32(arg, &ip4) == 0) return make_addr_obj(ip4);
        PyErr_Clear();
        U128 ip6 = {0ULL, 0ULL};
        if (u128_from_pylong(arg, &ip6) == 0) return make_addr6_obj(ip6);
        PyErr_Format(PyExc_ValueError, "%R does not appear to be an IPv4 or IPv6 address", arg);
        return NULL;
    }
    uint32_t ip4 = 0U;
    if (coerce_addr_u32(arg, &ip4) == 0) return make_addr_obj(ip4);
    PyErr_Clear();
    U128 ip6 = {0ULL, 0ULL};
    PyObject *sc = NULL;
    if (coerce_addr6_u128_scoped(arg, &ip6, &sc) == 0) {
        PyObject *res = make_addr6_obj_scoped(ip6, sc);
        Py_XDECREF(sc);
        return res;
    }
    PyErr_Clear();
    PyErr_Format(PyExc_ValueError, "%R does not appear to be an IPv4 or IPv6 address", arg);
    return NULL;
}

static PyObject *mod_ip_network_dual(PyObject *self, PyObject *args, PyObject *kwds) {
    (void)self;
    static char *kwlist[] = {"address", "strict", NULL};
    PyObject *addr_obj = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:ip_network", kwlist, &addr_obj, &strict)) {
        return NULL;
    }
    if (Py_IS_TYPE(addr_obj, &FastIPv4NetType)) { Py_INCREF(addr_obj); return addr_obj; }
    if (Py_IS_TYPE(addr_obj, &FastIPv6NetType)) { Py_INCREF(addr_obj); return addr_obj; }

    uint32_t n4 = 0U, m4 = 0U;
    uint8_t p4 = 32;
    if (parse_network_obj(addr_obj, strict, &n4, &m4, &p4) == 0) {
        return make_net_obj(n4, m4, p4);
    }
    if (!PyErr_ExceptionMatches(g_addr_val_err) && !PyErr_ExceptionMatches(g_netmask_val_err)) {
        return NULL;
    }
    PyErr_Clear();

    U128 n6 = {0ULL, 0ULL}, m6 = {0ULL, 0ULL};
    uint8_t p6 = 128;
    PyObject *sc = NULL;
    if (parse_network6_obj_scoped(addr_obj, strict, &n6, &m6, &p6, &sc) == 0) {
        PyObject *res = make_net6_obj_scoped(n6, m6, p6, sc);
        Py_XDECREF(sc);
        return res;
    }
    if (!PyErr_ExceptionMatches(g_addr_val_err) && !PyErr_ExceptionMatches(g_netmask_val_err)) {
        return NULL;
    }
    PyErr_Clear();
    PyErr_Format(PyExc_ValueError, "%R does not appear to be an IPv4 or IPv6 network", addr_obj);
    return NULL;
}
