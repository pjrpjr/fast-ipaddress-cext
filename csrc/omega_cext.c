#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define OMEGA_USE_LUT 1
#define OMEGA_USE_HINT 1
#define OMEGA_USE_UNROLL 1

static PyObject *g_addr_val_err = NULL;
static PyObject *g_netmask_val_err = NULL;
static int g_net_hash_is_tuple = 1;

typedef struct {
    uint32_t net;
    uint32_t mask;
} CIDRRule;

static CIDRRule g_priv_nets[32];
static int g_n_priv_nets = 0;
static CIDRRule g_priv_exc[16];
static int g_n_priv_exc = 0;
static uint8_t g_priv_hint[256];
static CIDRRule g_linklocal = {0xA9FE0000U, 0xFFFF0000U};
static CIDRRule g_loopback  = {0x7F000000U, 0xFF000000U};
static CIDRRule g_multicast = {0xE0000000U, 0xF0000000U};
static CIDRRule g_publicnet = {0x64400000U, 0xFFC00000U};
static CIDRRule g_reserved  = {0xF0000000U, 0xF0000000U};
static uint32_t g_unspecified = 0U;

static char g_oct_str[256][4];
static uint8_t g_oct_len[256];

static void init_oct_lut(void) {
    for (int i = 0; i < 256; i++) {
        if (i < 10) {
            g_oct_str[i][0] = (char)('0' + i);
            g_oct_str[i][1] = '\0';
            g_oct_len[i] = 1;
        } else if (i < 100) {
            g_oct_str[i][0] = (char)('0' + (i / 10));
            g_oct_str[i][1] = (char)('0' + (i % 10));
            g_oct_str[i][2] = '\0';
            g_oct_len[i] = 2;
        } else {
            g_oct_str[i][0] = (char)('0' + (i / 100));
            g_oct_str[i][1] = (char)('0' + ((i / 10) % 10));
            g_oct_str[i][2] = (char)('0' + (i % 10));
            g_oct_str[i][3] = '\0';
            g_oct_len[i] = 3;
        }
    }
}

static Py_ssize_t format_ipv4_buf(uint32_t ip, char *buf) {
#if OMEGA_USE_LUT
    Py_ssize_t pos = 0;
    uint32_t o0 = (ip >> 24) & 0xFFU;
    uint32_t o1 = (ip >> 16) & 0xFFU;
    uint32_t o2 = (ip >> 8) & 0xFFU;
    uint32_t o3 = ip & 0xFFU;
    uint8_t l0 = g_oct_len[o0]; memcpy(buf + pos, g_oct_str[o0], l0); pos += l0; buf[pos++] = '.';
    uint8_t l1 = g_oct_len[o1]; memcpy(buf + pos, g_oct_str[o1], l1); pos += l1; buf[pos++] = '.';
    uint8_t l2 = g_oct_len[o2]; memcpy(buf + pos, g_oct_str[o2], l2); pos += l2; buf[pos++] = '.';
    uint8_t l3 = g_oct_len[o3]; memcpy(buf + pos, g_oct_str[o3], l3); pos += l3;
    buf[pos] = '\0';
    return pos;
#else
    return (Py_ssize_t)snprintf(
        buf, 24, "%u.%u.%u.%u",
        (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU
    );
#endif
}

static int parse_ipv4_ascii(const char *s, Py_ssize_t len, uint32_t *out) {
    if (len < 7 || len > 15) return -1;
    Py_ssize_t i = 0;
    uint32_t res = 0U;
    for (int part = 0; part < 4; part++) {
        if (part > 0) {
            if (i >= len || s[i] != '.') return -1;
            i++;
        }
        if (i >= len) return -1;
        unsigned char c0 = (unsigned char)s[i];
        if (c0 < '0' || c0 > '9') return -1;
        uint32_t val = (uint32_t)(c0 - '0');
        i++;
        if (i < len && s[i] >= '0' && s[i] <= '9') {
            if (c0 == '0') return -1;
            val = val * 10U + (uint32_t)(s[i] - '0');
            i++;
            if (i < len && s[i] >= '0' && s[i] <= '9') {
                val = val * 10U + (uint32_t)(s[i] - '0');
                i++;
                if (val > 255U) return -1;
                if (i < len && s[i] >= '0' && s[i] <= '9') return -1;
            }
        }
        res = (res << 8) | val;
    }
    if (i != len) return -1;
    *out = res;
    return 0;
}

static int parse_inet_aton_ascii(const char *s, Py_ssize_t len, uint32_t *out) {
    /* inet_aton-style strict-decimal parser for requests.utils.is_ipv4_address */
    return parse_ipv4_ascii(s, len, out);
}

static int addr_is_private_u32(uint32_t ip) {
#if OMEGA_USE_HINT
    if (!g_priv_hint[(ip >> 24) & 0xFFU]) {
        return 0;
    }
#endif
    int matched = 0;
    for (int i = 0; i < g_n_priv_nets; i++) {
        if ((ip & g_priv_nets[i].mask) == g_priv_nets[i].net) {
            matched = 1;
            break;
        }
    }
    if (!matched) return 0;
    for (int i = 0; i < g_n_priv_exc; i++) {
        if ((ip & g_priv_exc[i].mask) == g_priv_exc[i].net) {
            return 0;
        }
    }
    return 1;
}

static int addr_is_global_u32(uint32_t ip) {
    if ((ip & g_publicnet.mask) == g_publicnet.net) return 0;
    return !addr_is_private_u32(ip);
}

static inline uint32_t mask_from_prefix(uint8_t plen) {
    return (plen == 0) ? 0U : (0xFFFFFFFFU << (32 - plen));
}

static inline uint8_t clz_u32_nonzero(uint32_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint8_t)__builtin_clz(x);
#else
    uint8_t n = 0;
    while ((x & 0x80000000U) == 0U) {
        n++;
        x <<= 1;
    }
    return n;
#endif
}

static inline uint8_t ctz_u32_nonzero(uint32_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint8_t)__builtin_ctz(x);
#else
    uint8_t n = 0;
    while ((x & 1U) == 0U) {
        n++;
        x >>= 1;
    }
    return n;
#endif
}

typedef struct {
    PyObject_HEAD
    uint32_t ip;
} FastIPv4AddrObject;

typedef struct {
    PyObject_HEAD
    uint32_t net_ip;
    uint32_t netmask;
    uint8_t prefixlen;
} FastIPv4NetObject;

static PyTypeObject FastIPv4AddrType;
static PyTypeObject FastIPv4NetType;

static PyObject *make_addr_obj(uint32_t ip) {
    FastIPv4AddrObject *obj = PyObject_New(FastIPv4AddrObject, &FastIPv4AddrType);
    if (!obj) return NULL;
    obj->ip = ip;
    return (PyObject *)obj;
}

static PyObject *make_net_obj(uint32_t net_ip, uint32_t netmask, uint8_t plen) {
    FastIPv4NetObject *obj = PyObject_New(FastIPv4NetObject, &FastIPv4NetType);
    if (!obj) return NULL;
    obj->net_ip = net_ip;
    obj->netmask = netmask;
    obj->prefixlen = plen;
    return (PyObject *)obj;
}

static int coerce_addr_u32(PyObject *obj, uint32_t *out) {
    if (Py_IS_TYPE(obj, &FastIPv4AddrType)) {
        *out = ((FastIPv4AddrObject *)obj)->ip;
        return 0;
    }
    if (PyUnicode_Check(obj)) {
        Py_ssize_t len = 0;
        const char *s = PyUnicode_AsUTF8AndSize(obj, &len);
        if (!s) return -1;
        if (parse_ipv4_ascii(s, len, out) != 0) {
            PyErr_Format(g_addr_val_err, "Expected 4 octets in %R", obj);
            return -1;
        }
        return 0;
    }
    if (PyBytes_CheckExact(obj)) {
        Py_ssize_t len = PyBytes_GET_SIZE(obj);
        if (len != 4) {
            PyErr_Format(g_addr_val_err, "Expected 4 bytes, got %zd", len);
            return -1;
        }
        const unsigned char *b = (const unsigned char *)PyBytes_AS_STRING(obj);
        *out = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
        return 0;
    }
    if (PyLong_Check(obj)) {
        unsigned long long v = PyLong_AsUnsignedLongLong(obj);
        if ((v == (unsigned long long)-1 && PyErr_Occurred()) || v > 0xFFFFFFFFULL) {
            if (PyErr_Occurred()) PyErr_Clear();
            PyErr_SetString(g_addr_val_err, "Address must be in 0..4294967295");
            return -1;
        }
        *out = (uint32_t)v;
        return 0;
    }
    if (PyObject_HasAttrString(obj, "_ip") && !PyObject_HasAttrString(obj, "netmask")) {
        PyObject *ip_attr = PyObject_GetAttrString(obj, "_ip");
        if (!ip_attr) return -1;
        if (PyLong_Check(ip_attr)) {
            unsigned long long v = PyLong_AsUnsignedLongLong(ip_attr);
            Py_DECREF(ip_attr);
            if (!(v == (unsigned long long)-1 && PyErr_Occurred()) && v <= 0xFFFFFFFFULL) {
                *out = (uint32_t)v;
                return 0;
            }
            if (PyErr_Occurred()) PyErr_Clear();
        } else {
            Py_DECREF(ip_attr);
        }
    }
    PyErr_Format(g_addr_val_err, "Unexpected IPv4 address %R", obj);
    return -1;
}

static int parse_prefix_or_mask(const char *rhs, Py_ssize_t rlen, uint32_t *out_mask, uint8_t *out_plen, PyObject *err_ctx) {
    if (rlen <= 0) {
        PyErr_Format(g_netmask_val_err, "Empty netmask in %R", err_ctx);
        return -1;
    }
    if (memchr(rhs, '.', (size_t)rlen) != NULL) {
        uint32_t m = 0U;
        if (parse_ipv4_ascii(rhs, rlen, &m) != 0) {
            PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", err_ctx);
            return -1;
        }
        if (m == 0U) {
            *out_mask = 0U;
            *out_plen = 0;
            return 0;
        }
        if (m == 0xFFFFFFFFU) {
            *out_mask = 0xFFFFFFFFU;
            *out_plen = 32;
            return 0;
        }
        uint32_t inv = ~m;
        if ((inv & (inv + 1U)) == 0U) {
            *out_mask = m;
            *out_plen = clz_u32_nonzero(inv);
            return 0;
        }
        if ((m & (m + 1U)) == 0U) {
            *out_mask = ~m;
            *out_plen = clz_u32_nonzero(m);
            return 0;
        }
        PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", err_ctx);
        return -1;
    }
    if (rlen > 4) {
        PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", err_ctx);
        return -1;
    }
    uint32_t plen = 0U;
    for (Py_ssize_t k = 0; k < rlen; k++) {
        if (rhs[k] < '0' || rhs[k] > '9') {
            PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", err_ctx);
            return -1;
        }
        plen = plen * 10U + (uint32_t)(rhs[k] - '0');
    }
    if (plen > 32U) {
        PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", err_ctx);
        return -1;
    }
    *out_plen = (uint8_t)plen;
    *out_mask = mask_from_prefix((uint8_t)plen);
    return 0;
}

static int parse_network_obj(PyObject *obj, int strict, uint32_t *out_net, uint32_t *out_mask, uint8_t *out_plen) {
    if (Py_IS_TYPE(obj, &FastIPv4NetType)) {
        FastIPv4NetObject *n = (FastIPv4NetObject *)obj;
        *out_net = n->net_ip;
        *out_mask = n->netmask;
        *out_plen = n->prefixlen;
        return 0;
    }
    if (PyUnicode_Check(obj)) {
        Py_ssize_t len = 0;
        const char *s = PyUnicode_AsUTF8AndSize(obj, &len);
        if (!s) return -1;
        const char *slash = (const char *)memchr(s, '/', (size_t)len);
        if (!slash) {
            uint32_t ip = 0U;
            if (parse_ipv4_ascii(s, len, &ip) != 0) {
                PyErr_Format(g_addr_val_err, "Expected 4 octets in %R", obj);
                return -1;
            }
            *out_net = ip;
            *out_mask = 0xFFFFFFFFU;
            *out_plen = 32;
            return 0;
        }
        Py_ssize_t lhs_len = (Py_ssize_t)(slash - s);
        Py_ssize_t rhs_len = len - lhs_len - 1;
        const char *rhs = slash + 1;
        if (memchr(rhs, '/', (size_t)rhs_len) != NULL) {
            PyErr_Format(g_addr_val_err, "Only one '/' permitted in %R", obj);
            return -1;
        }
        uint32_t ip = 0U;
        if (parse_ipv4_ascii(s, lhs_len, &ip) != 0) {
            PyErr_Format(g_addr_val_err, "Expected 4 octets in %R", obj);
            return -1;
        }
        uint32_t mask = 0U;
        uint8_t plen = 32;
        if (parse_prefix_or_mask(rhs, rhs_len, &mask, &plen, obj) != 0) {
            return -1;
        }
        if ((ip & ~mask) != 0U) {
            if (strict) {
                PyErr_Format(PyExc_ValueError, "%R has host bits set", obj);
                return -1;
            }
            ip &= mask;
        }
        *out_net = ip;
        *out_mask = mask;
        *out_plen = plen;
        return 0;
    }
    if (PyTuple_Check(obj)) {
        if (PyTuple_GET_SIZE(obj) != 2) {
            PyErr_Format(g_addr_val_err, "Expected 2-tuple for IPv4Network, got %R", obj);
            return -1;
        }
        uint32_t ip = 0U;
        if (coerce_addr_u32(PyTuple_GET_ITEM(obj, 0), &ip) != 0) return -1;
        PyObject *pobj = PyTuple_GET_ITEM(obj, 1);
        uint32_t mask = 0U;
        uint8_t plen = 32;
        if (PyUnicode_Check(pobj)) {
            Py_ssize_t rlen = 0;
            const char *rhs = PyUnicode_AsUTF8AndSize(pobj, &rlen);
            if (!rhs) return -1;
            if (parse_prefix_or_mask(rhs, rlen, &mask, &plen, pobj) != 0) return -1;
        } else if (PyLong_Check(pobj)) {
            long lv = PyLong_AsLong(pobj);
            if ((lv == -1 && PyErr_Occurred()) || lv < 0 || lv > 32) {
                if (PyErr_Occurred()) PyErr_Clear();
                PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", pobj);
                return -1;
            }
            plen = (uint8_t)lv;
            mask = mask_from_prefix(plen);
        } else {
            PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", pobj);
            return -1;
        }
        if ((ip & ~mask) != 0U) {
            if (strict) {
                PyErr_Format(PyExc_ValueError, "%R has host bits set", obj);
                return -1;
            }
            ip &= mask;
        }
        *out_net = ip;
        *out_mask = mask;
        *out_plen = plen;
        return 0;
    }
    uint32_t ip = 0U;
    if (coerce_addr_u32(obj, &ip) == 0) {
        *out_net = ip;
        *out_mask = 0xFFFFFFFFU;
        *out_plen = 32;
        return 0;
    }
    return -1;
}

/* ---- FastIPv4AddrType methods ---- */
static PyObject *addr_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"address", NULL};
    PyObject *addr_obj = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O:IPv4Address", kwlist, &addr_obj)) {
        return NULL;
    }
    uint32_t ip = 0U;
    if (coerce_addr_u32(addr_obj, &ip) != 0) return NULL;
    FastIPv4AddrObject *self = (FastIPv4AddrObject *)type->tp_alloc(type, 0);
    if (!self) return NULL;
    self->ip = ip;
    return (PyObject *)self;
}

static PyObject *addr_str(PyObject *self_obj) {
    char buf[24];
    Py_ssize_t n = format_ipv4_buf(((FastIPv4AddrObject *)self_obj)->ip, buf);
    return PyUnicode_FromStringAndSize(buf, n);
}

static PyObject *addr_repr(PyObject *self_obj) {
    char buf[48];
    memcpy(buf, "IPv4Address('", 13);
    Py_ssize_t n = format_ipv4_buf(((FastIPv4AddrObject *)self_obj)->ip, buf + 13);
    buf[13 + n] = '\'';
    buf[14 + n] = ')';
    buf[15 + n] = '\0';
    return PyUnicode_FromStringAndSize(buf, 15 + n);
}

static Py_hash_t addr_hash(PyObject *self_obj) {
    uint32_t ip = ((FastIPv4AddrObject *)self_obj)->ip;
    PyObject *hex_str = PyUnicode_FromFormat("0x%x", (unsigned int)ip);
    if (!hex_str) return -1;
    Py_hash_t h = PyObject_Hash(hex_str);
    Py_DECREF(hex_str);
    return h;
}

static PyObject *addr_int(PyObject *self_obj) {
    return PyLong_FromUnsignedLong((unsigned long)((FastIPv4AddrObject *)self_obj)->ip);
}

static PyObject *addr_add(PyObject *a, PyObject *b) {
    uint32_t ip = 0U;
    PyObject *other = NULL;
    if (Py_IS_TYPE(a, &FastIPv4AddrType) && PyLong_Check(b)) {
        ip = ((FastIPv4AddrObject *)a)->ip;
        other = b;
    } else if (Py_IS_TYPE(b, &FastIPv4AddrType) && PyLong_Check(a)) {
        ip = ((FastIPv4AddrObject *)b)->ip;
        other = a;
    } else {
        Py_RETURN_NOTIMPLEMENTED;
    }
    long long delta = PyLong_AsLongLong(other);
    if (delta == -1 && PyErr_Occurred()) {
        PyErr_Clear();
        PyErr_SetString(g_addr_val_err, "Address offset out of range");
        return NULL;
    }
    long long nv = (long long)ip + delta;
    if (nv < 0 || nv > 0xFFFFFFFFLL) {
        PyErr_SetString(g_addr_val_err, "Resulting IPv4 address out of range");
        return NULL;
    }
    return make_addr_obj((uint32_t)nv);
}

static PyObject *addr_sub(PyObject *a, PyObject *b) {
    if (!(Py_IS_TYPE(a, &FastIPv4AddrType) && PyLong_Check(b))) {
        Py_RETURN_NOTIMPLEMENTED;
    }
    uint32_t ip = ((FastIPv4AddrObject *)a)->ip;
    long long delta = PyLong_AsLongLong(b);
    if (delta == -1 && PyErr_Occurred()) {
        PyErr_Clear();
        PyErr_SetString(g_addr_val_err, "Address offset out of range");
        return NULL;
    }
    long long nv = (long long)ip - delta;
    if (nv < 0 || nv > 0xFFFFFFFFLL) {
        PyErr_SetString(g_addr_val_err, "Resulting IPv4 address out of range");
        return NULL;
    }
    return make_addr_obj((uint32_t)nv);
}

static PyObject *addr_richcmp(PyObject *a, PyObject *b, int op) {
    if (!Py_IS_TYPE(b, &FastIPv4AddrType)) {
        Py_RETURN_NOTIMPLEMENTED;
    }
    uint32_t x = ((FastIPv4AddrObject *)a)->ip;
    uint32_t y = ((FastIPv4AddrObject *)b)->ip;
    int r = 0;
    switch (op) {
        case Py_EQ: r = (x == y); break;
        case Py_NE: r = (x != y); break;
        case Py_LT: r = (x < y); break;
        case Py_LE: r = (x <= y); break;
        case Py_GT: r = (x > y); break;
        case Py_GE: r = (x >= y); break;
        default: Py_RETURN_NOTIMPLEMENTED;
    }
    return PyBool_FromLong(r);
}

static PyObject *addr_get_ip(PyObject *s, void *c) { return PyLong_FromUnsignedLong((unsigned long)((FastIPv4AddrObject *)s)->ip); }
static PyObject *addr_get_ver(PyObject *s, void *c) { return PyLong_FromLong(4); }
static PyObject *addr_get_maxp(PyObject *s, void *c) { return PyLong_FromLong(32); }
static PyObject *addr_get_packed(PyObject *s, void *c) {
    uint32_t ip = ((FastIPv4AddrObject *)s)->ip;
    unsigned char b[4] = {
        (unsigned char)((ip >> 24) & 0xFFU),
        (unsigned char)((ip >> 16) & 0xFFU),
        (unsigned char)((ip >> 8) & 0xFFU),
        (unsigned char)(ip & 0xFFU)
    };
    return PyBytes_FromStringAndSize((const char *)b, 4);
}
static PyObject *addr_get_str(PyObject *s, void *c) { return addr_str(s); }
static PyObject *addr_get_mcast(PyObject *s, void *c) {
    uint32_t ip = ((FastIPv4AddrObject *)s)->ip;
    return PyBool_FromLong((ip & g_multicast.mask) == g_multicast.net);
}
static PyObject *addr_get_priv(PyObject *s, void *c) {
    return PyBool_FromLong(addr_is_private_u32(((FastIPv4AddrObject *)s)->ip));
}
static PyObject *addr_get_glob(PyObject *s, void *c) {
    return PyBool_FromLong(addr_is_global_u32(((FastIPv4AddrObject *)s)->ip));
}
static PyObject *addr_get_unspec(PyObject *s, void *c) {
    return PyBool_FromLong(((FastIPv4AddrObject *)s)->ip == g_unspecified);
}
static PyObject *addr_get_res(PyObject *s, void *c) {
    uint32_t ip = ((FastIPv4AddrObject *)s)->ip;
    return PyBool_FromLong((ip & g_reserved.mask) == g_reserved.net);
}
static PyObject *addr_get_loop(PyObject *s, void *c) {
    uint32_t ip = ((FastIPv4AddrObject *)s)->ip;
    return PyBool_FromLong((ip & g_loopback.mask) == g_loopback.net);
}
static PyObject *addr_get_link(PyObject *s, void *c) {
    uint32_t ip = ((FastIPv4AddrObject *)s)->ip;
    return PyBool_FromLong((ip & g_linklocal.mask) == g_linklocal.net);
}

static PyGetSetDef addr_getset[] = {
    {"_ip", addr_get_ip, NULL, NULL, NULL},
    {"version", addr_get_ver, NULL, NULL, NULL},
    {"max_prefixlen", addr_get_maxp, NULL, NULL, NULL},
    {"packed", addr_get_packed, NULL, NULL, NULL},
    {"compressed", addr_get_str, NULL, NULL, NULL},
    {"exploded", addr_get_str, NULL, NULL, NULL},
    {"is_multicast", addr_get_mcast, NULL, NULL, NULL},
    {"is_private", addr_get_priv, NULL, NULL, NULL},
    {"is_global", addr_get_glob, NULL, NULL, NULL},
    {"is_unspecified", addr_get_unspec, NULL, NULL, NULL},
    {"is_reserved", addr_get_res, NULL, NULL, NULL},
    {"is_loopback", addr_get_loop, NULL, NULL, NULL},
    {"is_link_local", addr_get_link, NULL, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}
};

static PyNumberMethods addr_as_number = {
    .nb_add = addr_add,
    .nb_subtract = addr_sub,
    .nb_int = addr_int,
};

static PyTypeObject FastIPv4AddrType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fast_ipaddress.IPv4Address",
    .tp_basicsize = sizeof(FastIPv4AddrObject),
    .tp_itemsize = 0,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Zero-copy CPython C-API IPv4Address",
    .tp_new = addr_new,
    .tp_repr = addr_repr,
    .tp_str = addr_str,
    .tp_hash = addr_hash,
    .tp_richcompare = addr_richcmp,
    .tp_as_number = &addr_as_number,
    .tp_getset = addr_getset,
};

/* ---- FastIPv4NetType methods ---- */
static PyObject *net_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"address", "strict", NULL};
    PyObject *addr_obj = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:IPv4Network", kwlist, &addr_obj, &strict)) {
        return NULL;
    }
    uint32_t net_ip = 0U, mask = 0U;
    uint8_t plen = 32;
    if (parse_network_obj(addr_obj, strict, &net_ip, &mask, &plen) != 0) return NULL;
    FastIPv4NetObject *self = (FastIPv4NetObject *)type->tp_alloc(type, 0);
    if (!self) return NULL;
    self->net_ip = net_ip;
    self->netmask = mask;
    self->prefixlen = plen;
    return (PyObject *)self;
}

static PyObject *net_str(PyObject *self_obj) {
    FastIPv4NetObject *self = (FastIPv4NetObject *)self_obj;
    char buf[32];
    Py_ssize_t pos = format_ipv4_buf(self->net_ip, buf);
    buf[pos++] = '/';
    if (self->prefixlen < 10) {
        buf[pos++] = (char)('0' + self->prefixlen);
    } else {
        buf[pos++] = (char)('0' + (self->prefixlen / 10));
        buf[pos++] = (char)('0' + (self->prefixlen % 10));
    }
    buf[pos] = '\0';
    return PyUnicode_FromStringAndSize(buf, pos);
}

static PyObject *net_repr(PyObject *self_obj) {
    PyObject *s = net_str(self_obj);
    if (!s) return NULL;
    PyObject *r = PyUnicode_FromFormat("IPv4Network(%R)", s);
    Py_DECREF(s);
    return r;
}

static Py_hash_t net_hash(PyObject *self_obj) {
    FastIPv4NetObject *self = (FastIPv4NetObject *)self_obj;
    if (!g_net_hash_is_tuple) {
        PyObject *v = PyLong_FromUnsignedLong((unsigned long)(self->net_ip ^ self->netmask));
        if (!v) return -1;
        Py_hash_t h = PyObject_Hash(v);
        Py_DECREF(v);
        return h;
    }
    PyObject *a = PyLong_FromUnsignedLong((unsigned long)self->net_ip);
    PyObject *b = PyLong_FromUnsignedLong((unsigned long)self->netmask);
    if (!a || !b) {
        Py_XDECREF(a); Py_XDECREF(b);
        return -1;
    }
    PyObject *tup = PyTuple_New(2);
    if (!tup) {
        Py_DECREF(a); Py_DECREF(b);
        return -1;
    }
    PyTuple_SET_ITEM(tup, 0, a);
    PyTuple_SET_ITEM(tup, 1, b);
    Py_hash_t h = PyObject_Hash(tup);
    Py_DECREF(tup);
    return h;
}

static int net_contains(PyObject *self_obj, PyObject *other) {
    if (!Py_IS_TYPE(other, &FastIPv4AddrType)) return 0;
    FastIPv4NetObject *self = (FastIPv4NetObject *)self_obj;
    uint32_t ip = ((FastIPv4AddrObject *)other)->ip;
    return (ip & self->netmask) == self->net_ip ? 1 : 0;
}

static PyObject *net_richcmp(PyObject *a, PyObject *b, int op) {
    if (!Py_IS_TYPE(b, &FastIPv4NetType)) Py_RETURN_NOTIMPLEMENTED;
    FastIPv4NetObject *na = (FastIPv4NetObject *)a;
    FastIPv4NetObject *nb = (FastIPv4NetObject *)b;
    int r = 0;
    if (na->net_ip != nb->net_ip) {
        int cmp = (na->net_ip < nb->net_ip) ? -1 : 1;
        switch (op) {
            case Py_EQ: r = 0; break;
            case Py_NE: r = 1; break;
            case Py_LT: r = (cmp < 0); break;
            case Py_LE: r = (cmp <= 0); break;
            case Py_GT: r = (cmp > 0); break;
            case Py_GE: r = (cmp >= 0); break;
            default: Py_RETURN_NOTIMPLEMENTED;
        }
    } else if (na->netmask != nb->netmask) {
        int cmp = (na->netmask < nb->netmask) ? -1 : 1;
        switch (op) {
            case Py_EQ: r = 0; break;
            case Py_NE: r = 1; break;
            case Py_LT: r = (cmp < 0); break;
            case Py_LE: r = (cmp <= 0); break;
            case Py_GT: r = (cmp > 0); break;
            case Py_GE: r = (cmp >= 0); break;
            default: Py_RETURN_NOTIMPLEMENTED;
        }
    } else {
        switch (op) {
            case Py_EQ: r = 1; break;
            case Py_NE: r = 0; break;
            case Py_LT: r = 0; break;
            case Py_LE: r = 1; break;
            case Py_GT: r = 0; break;
            case Py_GE: r = 1; break;
            default: Py_RETURN_NOTIMPLEMENTED;
        }
    }
    return PyBool_FromLong(r);
}

static PyObject *net_overlaps(PyObject *self_obj, PyObject *other) {
    if (!Py_IS_TYPE(other, &FastIPv4NetType)) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv4Network");
        return NULL;
    }
    FastIPv4NetObject *a = (FastIPv4NetObject *)self_obj;
    FastIPv4NetObject *b = (FastIPv4NetObject *)other;
    uint32_t m = a->netmask & b->netmask;
    return PyBool_FromLong((a->net_ip & m) == (b->net_ip & m));
}

static PyObject *net_subnet_of(PyObject *self_obj, PyObject *other) {
    if (!Py_IS_TYPE(other, &FastIPv4NetType)) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv4Network");
        return NULL;
    }
    FastIPv4NetObject *a = (FastIPv4NetObject *)self_obj;
    FastIPv4NetObject *b = (FastIPv4NetObject *)other;
    int r = (a->prefixlen >= b->prefixlen) && ((a->net_ip & b->netmask) == b->net_ip);
    return PyBool_FromLong(r);
}

static PyObject *net_supernet_of(PyObject *self_obj, PyObject *other) {
    if (!Py_IS_TYPE(other, &FastIPv4NetType)) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv4Network");
        return NULL;
    }
    FastIPv4NetObject *a = (FastIPv4NetObject *)self_obj;
    FastIPv4NetObject *b = (FastIPv4NetObject *)other;
    int r = (a->prefixlen <= b->prefixlen) && ((b->net_ip & a->netmask) == a->net_ip);
    return PyBool_FromLong(r);
}

static PyObject *net_get_ver(PyObject *s, void *c) { return PyLong_FromLong(4); }
static PyObject *net_get_maxp(PyObject *s, void *c) { return PyLong_FromLong(32); }
static PyObject *net_get_plen(PyObject *s, void *c) { return PyLong_FromLong(((FastIPv4NetObject *)s)->prefixlen); }
static PyObject *net_get_num_addrs(PyObject *s, void *c) {
    uint64_t cnt = 1ULL << (32 - ((FastIPv4NetObject *)s)->prefixlen);
    return PyLong_FromUnsignedLongLong(cnt);
}
static PyObject *net_get_net_addr(PyObject *s, void *c) {
    return make_addr_obj(((FastIPv4NetObject *)s)->net_ip);
}
static PyObject *net_get_bcast_addr(PyObject *s, void *c) {
    FastIPv4NetObject *n = (FastIPv4NetObject *)s;
    return make_addr_obj(n->net_ip | (~n->netmask));
}
static PyObject *net_get_netmask(PyObject *s, void *c) {
    return make_addr_obj(((FastIPv4NetObject *)s)->netmask);
}
static PyObject *net_get_hostmask(PyObject *s, void *c) {
    return make_addr_obj(~((FastIPv4NetObject *)s)->netmask);
}
static PyObject *net_get_with_prefixlen(PyObject *s, void *c) { return net_str(s); }
static PyObject *net_get_with_netmask(PyObject *s, void *c) {
    FastIPv4NetObject *n = (FastIPv4NetObject *)s;
    char buf[48];
    Py_ssize_t p = format_ipv4_buf(n->net_ip, buf);
    buf[p++] = '/';
    p += format_ipv4_buf(n->netmask, buf + p);
    return PyUnicode_FromStringAndSize(buf, p);
}
static PyObject *net_get_with_hostmask(PyObject *s, void *c) {
    FastIPv4NetObject *n = (FastIPv4NetObject *)s;
    char buf[48];
    Py_ssize_t p = format_ipv4_buf(n->net_ip, buf);
    buf[p++] = '/';
    p += format_ipv4_buf(~n->netmask, buf + p);
    return PyUnicode_FromStringAndSize(buf, p);
}
static PyObject *net_get_priv(PyObject *s, void *c) {
    FastIPv4NetObject *n = (FastIPv4NetObject *)s;
    uint32_t bcast = n->net_ip | (~n->netmask);
    return PyBool_FromLong(addr_is_private_u32(n->net_ip) && addr_is_private_u32(bcast));
}
static PyObject *net_get_glob(PyObject *s, void *c) {
    FastIPv4NetObject *n = (FastIPv4NetObject *)s;
    uint32_t bcast = n->net_ip | (~n->netmask);
    return PyBool_FromLong(addr_is_global_u32(n->net_ip) && addr_is_global_u32(bcast));
}

static PySequenceMethods net_as_sequence = {
    .sq_contains = net_contains,
};

static PyMethodDef net_methods[] = {
    {"overlaps", net_overlaps, METH_O, NULL},
    {"subnet_of", net_subnet_of, METH_O, NULL},
    {"supernet_of", net_supernet_of, METH_O, NULL},
    {NULL, NULL, 0, NULL}
};

static PyGetSetDef net_getset[] = {
    {"version", net_get_ver, NULL, NULL, NULL},
    {"max_prefixlen", net_get_maxp, NULL, NULL, NULL},
    {"prefixlen", net_get_plen, NULL, NULL, NULL},
    {"num_addresses", net_get_num_addrs, NULL, NULL, NULL},
    {"network_address", net_get_net_addr, NULL, NULL, NULL},
    {"broadcast_address", net_get_bcast_addr, NULL, NULL, NULL},
    {"netmask", net_get_netmask, NULL, NULL, NULL},
    {"hostmask", net_get_hostmask, NULL, NULL, NULL},
    {"with_prefixlen", net_get_with_prefixlen, NULL, NULL, NULL},
    {"compressed", net_get_with_prefixlen, NULL, NULL, NULL},
    {"exploded", net_get_with_prefixlen, NULL, NULL, NULL},
    {"with_netmask", net_get_with_netmask, NULL, NULL, NULL},
    {"with_hostmask", net_get_with_hostmask, NULL, NULL, NULL},
    {"is_private", net_get_priv, NULL, NULL, NULL},
    {"is_global", net_get_glob, NULL, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}
};

static PyTypeObject FastIPv4NetType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fast_ipaddress.IPv4Network",
    .tp_basicsize = sizeof(FastIPv4NetObject),
    .tp_itemsize = 0,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Zero-copy CPython C-API IPv4Network",
    .tp_new = net_new,
    .tp_repr = net_repr,
    .tp_str = net_str,
    .tp_hash = net_hash,
    .tp_richcompare = net_richcmp,
    .tp_as_sequence = &net_as_sequence,
    .tp_methods = net_methods,
    .tp_getset = net_getset,
};

/* ---- Module Functions ---- */
static PyObject *mod_ip_address(PyObject *self, PyObject *arg) {
    uint32_t ip = 0U;
    if (coerce_addr_u32(arg, &ip) != 0) return NULL;
    return make_addr_obj(ip);
}

static PyObject *mod_ip_network(PyObject *self, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"address", "strict", NULL};
    PyObject *addr_obj = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:ip_network", kwlist, &addr_obj, &strict)) {
        return NULL;
    }
    uint32_t net_ip = 0U, mask = 0U;
    uint8_t plen = 32;
    if (parse_network_obj(addr_obj, strict, &net_ip, &mask, &plen) != 0) return NULL;
    return make_net_obj(net_ip, mask, plen);
}

static PyObject *mod_summarize_range(PyObject *self, PyObject *args) {
    PyObject *first_obj = NULL, *last_obj = NULL;
    if (!PyArg_ParseTuple(args, "OO:summarize_address_range", &first_obj, &last_obj)) return NULL;
    uint32_t first = 0U, last = 0U;
    if (coerce_addr_u32(first_obj, &first) != 0) return NULL;
    if (coerce_addr_u32(last_obj, &last) != 0) return NULL;
    if (first > last) {
        PyErr_Format(PyExc_ValueError, "%R must be <= %R", first_obj, last_obj);
        return NULL;
    }
    PyObject *out = PyList_New(0);
    if (!out) return NULL;
    uint64_t cur = (uint64_t)first;
    uint64_t end = (uint64_t)last;
    while (cur <= end) {
        int tz = (cur == 0ULL) ? 32 : (int)ctz_u32_nonzero((uint32_t)cur);
        uint64_t rem = end - cur + 1ULL;
        int nbits = 0;
        while ((nbits < tz) && ((1ULL << (nbits + 1)) <= rem)) {
            nbits++;
        }
        uint8_t plen = (uint8_t)(32 - nbits);
        uint32_t mask = mask_from_prefix(plen);
        PyObject *net = make_net_obj((uint32_t)cur, mask, plen);
        if (!net || PyList_Append(out, net) < 0) {
            Py_XDECREF(net); Py_DECREF(out);
            return NULL;
        }
        Py_DECREF(net);
        cur += (1ULL << nbits);
    }
    return out;
}

typedef struct {
    uint32_t net;
    uint8_t plen;
} NetItem;

static int cmp_net_item(const void *pa, const void *pb) {
    const NetItem *a = (const NetItem *)pa;
    const NetItem *b = (const NetItem *)pb;
    if (a->net != b->net) return (a->net < b->net) ? -1 : 1;
    if (a->plen != b->plen) return (a->plen < b->plen) ? -1 : 1;
    return 0;
}

static PyObject *mod_collapse_addresses(PyObject *self, PyObject *seq) {
    PyObject *it = PyObject_GetIter(seq);
    if (!it) return NULL;
    Py_ssize_t cap = 16, n = 0;
    NetItem *arr = (NetItem *)PyMem_Malloc((size_t)cap * sizeof(NetItem));
    if (!arr) { Py_DECREF(it); return PyErr_NoMemory(); }
    PyObject *item = NULL;
    while ((item = PyIter_Next(it)) != NULL) {
        uint32_t net_ip = 0U, mask = 0U;
        uint8_t plen = 32;
        if (parse_network_obj(item, 1, &net_ip, &mask, &plen) != 0) {
            Py_DECREF(item); Py_DECREF(it); PyMem_Free(arr);
            return NULL;
        }
        Py_DECREF(item);
        if (n == cap) {
            cap *= 2;
            NetItem *nbuf = (NetItem *)PyMem_Realloc(arr, (size_t)cap * sizeof(NetItem));
            if (!nbuf) { Py_DECREF(it); PyMem_Free(arr); return PyErr_NoMemory(); }
            arr = nbuf;
        }
        arr[n].net = net_ip;
        arr[n].plen = plen;
        n++;
    }
    Py_DECREF(it);
    if (PyErr_Occurred()) { PyMem_Free(arr); return NULL; }
    if (n == 0) {
        PyMem_Free(arr);
        return PyList_New(0);
    }
    qsort(arr, (size_t)n, sizeof(NetItem), cmp_net_item);
    /* Filter out duplicates and networks already contained by a broader preceding net, then stack-merge siblings */
    NetItem *stk = (NetItem *)PyMem_Malloc((size_t)n * sizeof(NetItem));
    if (!stk) { PyMem_Free(arr); return PyErr_NoMemory(); }
    Py_ssize_t top = 0;
    for (Py_ssize_t i = 0; i < n; i++) {
        NetItem cur = arr[i];
        if (top > 0) {
            NetItem prev = stk[top - 1];
            uint32_t pmask = mask_from_prefix(prev.plen);
            if ((cur.net & pmask) == prev.net && cur.plen >= prev.plen) {
                continue;
            }
        }
        stk[top++] = cur;
        while (top >= 2) {
            NetItem b = stk[top - 1];
            NetItem a = stk[top - 2];
            if (a.plen != b.plen || a.plen == 0) break;
            uint32_t bit = 1U << (32 - a.plen);
            if ((a.net ^ bit) == b.net && (a.net & bit) == 0U) {
                stk[top - 2].plen = (uint8_t)(a.plen - 1);
                top--;
            } else {
                break;
            }
        }
    }
    PyObject *out = PyList_New(top);
    if (!out) { PyMem_Free(arr); PyMem_Free(stk); return NULL; }
    for (Py_ssize_t i = 0; i < top; i++) {
        PyObject *no = make_net_obj(stk[i].net, mask_from_prefix(stk[i].plen), stk[i].plen);
        if (!no) { Py_DECREF(out); PyMem_Free(arr); PyMem_Free(stk); return NULL; }
        PyList_SET_ITEM(out, i, no);
    }
    PyMem_Free(arr);
    PyMem_Free(stk);
    return out;
}

static PyObject *mod_is_ipv4_address(PyObject *self, PyObject *arg) {
    if (!PyUnicode_Check(arg)) Py_RETURN_FALSE;
    Py_ssize_t len = 0;
    const char *s = PyUnicode_AsUTF8AndSize(arg, &len);
    if (!s) { PyErr_Clear(); Py_RETURN_FALSE; }
    uint32_t ip = 0U;
    if (parse_inet_aton_ascii(s, len, &ip) == 0) Py_RETURN_TRUE;
    Py_RETURN_FALSE;
}

static PyObject *mod_dotted_netmask(PyObject *self, PyObject *arg) {
    long bits = 0;
    if (PyLong_Check(arg)) {
        bits = PyLong_AsLong(arg);
    } else if (PyUnicode_Check(arg)) {
        Py_ssize_t len = 0;
        const char *s = PyUnicode_AsUTF8AndSize(arg, &len);
        if (!s) return NULL;
        if (len <= 0 || len > 3) { PyErr_SetString(PyExc_ValueError, "Invalid netmask bits"); return NULL; }
        for (Py_ssize_t i = 0; i < len; i++) {
            if (s[i] < '0' || s[i] > '9') { PyErr_SetString(PyExc_ValueError, "Invalid netmask bits"); return NULL; }
            bits = bits * 10 + (s[i] - '0');
        }
    } else {
        bits = PyLong_AsLong(arg);
        if (bits == -1 && PyErr_Occurred()) return NULL;
    }
    if (bits < 0 || bits > 32) {
        PyErr_SetString(PyExc_ValueError, "Netmask bits must be 0..32");
        return NULL;
    }
    uint32_t m = mask_from_prefix((uint8_t)bits);
    char buf[24];
    Py_ssize_t n = format_ipv4_buf(m, buf);
    return PyUnicode_FromStringAndSize(buf, n);
}

static PyObject *mod_address_in_network(PyObject *self, PyObject *args) {
    PyObject *ip_obj = NULL, *net_obj = NULL;
    if (!PyArg_ParseTuple(args, "OO:address_in_network", &ip_obj, &net_obj)) return NULL;
    uint32_t ip = 0U;
    if (!PyUnicode_Check(ip_obj)) Py_RETURN_FALSE;
    Py_ssize_t ilen = 0;
    const char *is = PyUnicode_AsUTF8AndSize(ip_obj, &ilen);
    if (!is || parse_ipv4_ascii(is, ilen, &ip) != 0) Py_RETURN_FALSE;
    uint32_t net_ip = 0U, mask = 0U;
    uint8_t plen = 32;
    if (parse_network_obj(net_obj, 0, &net_ip, &mask, &plen) != 0) {
        PyErr_Clear();
        Py_RETURN_FALSE;
    }
    return PyBool_FromLong((ip & mask) == net_ip);
}

static PyObject *mod_is_valid_cidr(PyObject *self, PyObject *arg) {
    if (!PyUnicode_Check(arg)) Py_RETURN_FALSE;
    Py_ssize_t len = 0;
    const char *s = PyUnicode_AsUTF8AndSize(arg, &len);
    if (!s) { PyErr_Clear(); Py_RETURN_FALSE; }
    const char *slash = (const char *)memchr(s, '/', (size_t)len);
    if (!slash) Py_RETURN_FALSE;
    Py_ssize_t lhs_len = (Py_ssize_t)(slash - s);
    Py_ssize_t rhs_len = len - lhs_len - 1;
    const char *rhs = slash + 1;
    uint32_t ip = 0U;
    if (parse_ipv4_ascii(s, lhs_len, &ip) != 0) Py_RETURN_FALSE;
    if (rhs_len <= 0 || rhs_len > 3) Py_RETURN_FALSE;
    long plen = 0;
    for (Py_ssize_t k = 0; k < rhs_len; k++) {
        if (rhs[k] < '0' || rhs[k] > '9') Py_RETURN_FALSE;
        plen = plen * 10 + (rhs[k] - '0');
    }
    return PyBool_FromLong(plen >= 1 && plen <= 32);
}

static PyObject *mod_batch_is_private(PyObject *self, PyObject *seq) {
    PyObject *fast = PySequence_Fast(seq, "Expected sequence");
    if (!fast) return NULL;
    Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject **items = PySequence_Fast_ITEMS(fast);
    PyObject *out = PyList_New(n);
    if (!out) { Py_DECREF(fast); return NULL; }
    for (Py_ssize_t i = 0; i < n; i++) {
        uint32_t ip = 0U;
        PyObject *item = items[i];
        int res = -1;
        if (PyUnicode_Check(item)) {
            Py_ssize_t len = 0;
            const char *s = PyUnicode_AsUTF8AndSize(item, &len);
            if (s && parse_ipv4_ascii(s, len, &ip) == 0) {
                res = addr_is_private_u32(ip);
            }
        } else if (Py_IS_TYPE(item, &FastIPv4AddrType)) {
            res = addr_is_private_u32(((FastIPv4AddrObject *)item)->ip);
        }
        if (res < 0) {
            Py_DECREF(out); Py_DECREF(fast);
            PyErr_Format(g_addr_val_err, "Invalid IPv4 in batch at index %zd", i);
            return NULL;
        }
        PyObject *b = res ? Py_True : Py_False;
        Py_INCREF(b);
        PyList_SET_ITEM(out, i, b);
    }
    Py_DECREF(fast);
    return out;
}

static PyMethodDef omega_methods[] = {
    {"ip_address", mod_ip_address, METH_O, NULL},
    {"ip_network", (PyCFunction)mod_ip_network, METH_VARARGS | METH_KEYWORDS, NULL},
    {"summarize_address_range", mod_summarize_range, METH_VARARGS, NULL},
    {"collapse_addresses", mod_collapse_addresses, METH_O, NULL},
    {"is_ipv4_address", mod_is_ipv4_address, METH_O, NULL},
    {"dotted_netmask", mod_dotted_netmask, METH_O, NULL},
    {"address_in_network", mod_address_in_network, METH_VARARGS, NULL},
    {"is_valid_cidr", mod_is_valid_cidr, METH_O, NULL},
    {"batch_is_private", mod_batch_is_private, METH_O, NULL},
    {NULL, NULL, 0, NULL}
};

static int load_net_pair(PyObject *net_obj, CIDRRule *rule) {
    PyObject *na = PyObject_GetAttrString(net_obj, "network_address");
    PyObject *nm = PyObject_GetAttrString(net_obj, "netmask");
    if (!na || !nm) { Py_XDECREF(na); Py_XDECREF(nm); return -1; }
    PyObject *na_i = PyObject_GetAttrString(na, "_ip");
    PyObject *nm_i = PyObject_GetAttrString(nm, "_ip");
    Py_DECREF(na); Py_DECREF(nm);
    if (!na_i || !nm_i) { Py_XDECREF(na_i); Py_XDECREF(nm_i); return -1; }
    rule->net = (uint32_t)PyLong_AsUnsignedLong(na_i);
    rule->mask = (uint32_t)PyLong_AsUnsignedLong(nm_i);
    Py_DECREF(na_i); Py_DECREF(nm_i);
    return PyErr_Occurred() ? -1 : 0;
}

static int init_constants_from_stdlib(void) {
    PyObject *mod = PyImport_ImportModule("ipaddress");
    if (!mod) return -1;
    g_addr_val_err = PyObject_GetAttrString(mod, "AddressValueError");
    g_netmask_val_err = PyObject_GetAttrString(mod, "NetmaskValueError");
    PyObject *ipv4net_cls = PyObject_GetAttrString(mod, "IPv4Network");
    if (ipv4net_cls) {
        PyObject *probe_arg = PyUnicode_FromString("0.0.0.0/0");
        if (probe_arg) {
            PyObject *probe_net = PyObject_CallOneArg(ipv4net_cls, probe_arg);
            Py_DECREF(probe_arg);
            if (probe_net) {
                Py_hash_t h_probe = PyObject_Hash(probe_net);
                Py_DECREF(probe_net);
                if (h_probe != -1) {
                    g_net_hash_is_tuple = (h_probe == 0) ? 0 : 1;
                } else {
                    PyErr_Clear();
                }
            } else {
                PyErr_Clear();
            }
        }
        Py_DECREF(ipv4net_cls);
    } else {
        PyErr_Clear();
    }
    PyObject *consts = PyObject_GetAttrString(mod, "_IPv4Constants");
    Py_DECREF(mod);
    if (!g_addr_val_err || !g_netmask_val_err || !consts) {
        Py_XDECREF(consts);
        return -1;
    }
    PyObject *pnets = PyObject_GetAttrString(consts, "_private_networks");
    if (!pnets) { Py_DECREF(consts); return -1; }
    PyObject *pexc = PyObject_GetAttrString(consts, "_private_networks_exceptions");
    if (!pexc) PyErr_Clear();
    PyObject *ll = PyObject_GetAttrString(consts, "_linklocal_network");
    if (!ll) PyErr_Clear();
    PyObject *lb = PyObject_GetAttrString(consts, "_loopback_network");
    if (!lb) PyErr_Clear();
    PyObject *mc = PyObject_GetAttrString(consts, "_multicast_network");
    if (!mc) PyErr_Clear();
    PyObject *pub = PyObject_GetAttrString(consts, "_public_network");
    if (!pub) PyErr_Clear();
    PyObject *res = PyObject_GetAttrString(consts, "_reserved_network");
    if (!res) PyErr_Clear();
    Py_DECREF(consts);
    memset(g_priv_hint, 0, sizeof(g_priv_hint));
    Py_ssize_t np = PySequence_Size(pnets);
    g_n_priv_nets = 0;
    for (Py_ssize_t i = 0; i < np && g_n_priv_nets < 32; i++) {
        PyObject *item = PySequence_GetItem(pnets, i);
        if (!item) continue;
        CIDRRule r;
        if (load_net_pair(item, &r) == 0) {
            g_priv_nets[g_n_priv_nets++] = r;
            uint32_t top_mask = (r.mask >> 24) & 0xFFU;
            uint32_t top_net  = (r.net >> 24) & 0xFFU;
            for (uint32_t oct = 0; oct < 256; oct++) {
                if ((oct & top_mask) == top_net) g_priv_hint[oct] = 1;
            }
        }
        Py_DECREF(item);
    }
    g_n_priv_exc = 0;
    if (pexc) {
        Py_ssize_t ne = PySequence_Size(pexc);
        for (Py_ssize_t i = 0; i < ne && g_n_priv_exc < 16; i++) {
            PyObject *item = PySequence_GetItem(pexc, i);
            if (!item) continue;
            CIDRRule r;
            if (load_net_pair(item, &r) == 0) g_priv_exc[g_n_priv_exc++] = r;
            Py_DECREF(item);
        }
    }
    if (ll) load_net_pair(ll, &g_linklocal);
    if (lb) load_net_pair(lb, &g_loopback);
    if (mc) load_net_pair(mc, &g_multicast);
    if (pub) load_net_pair(pub, &g_publicnet);
    if (res) load_net_pair(res, &g_reserved);
    Py_DECREF(pnets);
    Py_XDECREF(pexc);
    Py_XDECREF(ll);
    Py_XDECREF(lb);
    Py_XDECREF(mc);
    Py_XDECREF(pub);
    Py_XDECREF(res);
    return 0;
}

static struct PyModuleDef omega_module = {
    PyModuleDef_HEAD_INIT,
    "_omega_cext",
    "Zero-copy CPython C-API IPv4 drop-in engine",
    -1,
    omega_methods
};

PyMODINIT_FUNC PyInit__omega_cext(void) {
    init_oct_lut();
    if (init_constants_from_stdlib() != 0) return NULL;
    if (PyType_Ready(&FastIPv4AddrType) < 0) return NULL;
    if (PyType_Ready(&FastIPv4NetType) < 0) return NULL;
    PyObject *m = PyModule_Create(&omega_module);
    if (!m) return NULL;
    Py_INCREF(&FastIPv4AddrType);
    PyModule_AddObject(m, "IPv4Address", (PyObject *)&FastIPv4AddrType);
    Py_INCREF(&FastIPv4NetType);
    PyModule_AddObject(m, "IPv4Network", (PyObject *)&FastIPv4NetType);
    Py_INCREF(g_addr_val_err);
    PyModule_AddObject(m, "AddressValueError", g_addr_val_err);
    Py_INCREF(g_netmask_val_err);
    PyModule_AddObject(m, "NetmaskValueError", g_netmask_val_err);
    return m;
}
