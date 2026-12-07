#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stddef.h>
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
static PyTypeObject FastIPv6AddrType;
static PyTypeObject FastIPv6NetType;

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
        if (!s) {
            PyErr_Clear();
            PyErr_Format(g_addr_val_err, "Expected 4 octets in %R", obj);
            return -1;
        }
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
    PyObject *ver = PyObject_GetAttrString(obj, "version");
    if (ver) {
        long ver_num = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (ver_num == -1 && PyErr_Occurred()) {
            PyErr_Clear();
        } else if (ver_num == 4 && !PyObject_HasAttrString(obj, "netmask")) {
            PyObject *ip_attr = PyObject_GetAttrString(obj, "_ip");
            if (ip_attr) {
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
            } else {
                PyErr_Clear();
            }
        }
    } else {
        PyErr_Clear();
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
    uint32_t plen = 0U;
    for (Py_ssize_t k = 0; k < rlen; k++) {
        if (rhs[k] < '0' || rhs[k] > '9') {
            PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", err_ctx);
            return -1;
        }
        plen = plen * 10U + (uint32_t)(rhs[k] - '0');
        if (plen > 32U) {
            PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", err_ctx);
            return -1;
        }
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
        const char *s = NULL;
        Py_ssize_t len = 0;
        if (PyUnicode_IS_COMPACT_ASCII(obj)) {
            s = (const char *)PyUnicode_1BYTE_DATA(obj);
            len = PyUnicode_GET_LENGTH(obj);
        } else {
            Py_ssize_t ulen = PyUnicode_GET_LENGTH(obj);
            Py_ssize_t sidx = PyUnicode_FindChar(obj, '/', 0, ulen, 1);
            if (sidx < 0) {
                PyErr_Format(g_addr_val_err, "Expected 4 octets in %R", obj);
                return -1;
            }
            if (PyUnicode_FindChar(obj, '/', sidx + 1, ulen, 1) >= 0) {
                PyErr_Format(g_addr_val_err, "Only one '/' permitted in %R", obj);
                return -1;
            }
            PyObject *lhs_obj = PyUnicode_Substring(obj, 0, sidx);
            PyObject *rhs_obj = PyUnicode_Substring(obj, sidx + 1, ulen);
            if (!lhs_obj || !rhs_obj) {
                Py_XDECREF(lhs_obj); Py_XDECREF(rhs_obj);
                return -1;
            }
            uint32_t ip = 0U;
            if (!PyUnicode_IS_COMPACT_ASCII(lhs_obj) ||
                parse_ipv4_ascii((const char *)PyUnicode_1BYTE_DATA(lhs_obj), PyUnicode_GET_LENGTH(lhs_obj), &ip) != 0) {
                Py_DECREF(lhs_obj); Py_DECREF(rhs_obj);
                PyErr_Format(g_addr_val_err, "Expected 4 octets in %R", obj);
                return -1;
            }
            Py_DECREF(lhs_obj);
            if (!PyUnicode_IS_COMPACT_ASCII(rhs_obj)) {
                Py_DECREF(rhs_obj);
                PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", obj);
                return -1;
            }
            uint32_t mask = 0U;
            uint8_t plen = 32;
            int prc = parse_prefix_or_mask(
                (const char *)PyUnicode_1BYTE_DATA(rhs_obj),
                PyUnicode_GET_LENGTH(rhs_obj),
                &mask,
                &plen,
                obj
            );
            Py_DECREF(rhs_obj);
            if (prc != 0) return -1;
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
        Py_ssize_t tlen = PyTuple_GET_SIZE(obj);
        if (tlen == 0) {
            PyErr_SetString(PyExc_IndexError, "tuple index out of range");
            return -1;
        }
        if (tlen == 1) {
            uint32_t ip = 0U;
            if (coerce_addr_u32(PyTuple_GET_ITEM(obj, 0), &ip) != 0) return -1;
            *out_net = ip;
            *out_mask = 0xFFFFFFFFU;
            *out_plen = 32;
            return 0;
        }
        if (tlen != 2) {
            PyErr_Format(PyExc_ValueError, "Expected 1- or 2-tuple for IPv4Network, got %R", obj);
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
            if (!rhs) {
                PyErr_Clear();
                PyErr_Format(g_netmask_val_err, "%R is not a valid netmask", pobj);
                return -1;
            }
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
    PyObject *ver = PyObject_GetAttrString(obj, "version");
    if (ver) {
        long ver_num = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (ver_num == -1 && PyErr_Occurred()) {
            PyErr_Clear();
        } else if (ver_num == 4) {
            PyObject *na = PyObject_GetAttrString(obj, "network_address");
            PyObject *pl = PyObject_GetAttrString(obj, "prefixlen");
            if (na && pl) {
                uint32_t ip = 0U;
                long pv = PyLong_AsLong(pl);
                int rc = coerce_addr_u32(na, &ip);
                Py_DECREF(na); Py_DECREF(pl);
                if (rc == 0 && !(pv == -1 && PyErr_Occurred()) && pv >= 0 && pv <= 32) {
                    uint8_t plen = (uint8_t)pv;
                    uint32_t mask = mask_from_prefix(plen);
                    *out_net = ip & mask;
                    *out_mask = mask;
                    *out_plen = plen;
                    return 0;
                }
                if (PyErr_Occurred()) PyErr_Clear();
            } else {
                Py_XDECREF(na); Py_XDECREF(pl);
                if (PyErr_Occurred()) PyErr_Clear();
            }
        }
    } else {
        PyErr_Clear();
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
    uint32_t ip = 0U;
    if (Py_IS_TYPE(other, &FastIPv4AddrType)) {
        ip = ((FastIPv4AddrObject *)other)->ip;
    } else {
        PyObject *ver = PyObject_GetAttrString(other, "version");
        if (!ver) { PyErr_Clear(); return 0; }
        long v = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (v != 4 || PyErr_Occurred()) { PyErr_Clear(); return 0; }
        if (PyObject_HasAttrString(other, "prefixlen")) return 0;
        PyObject *ip_i = PyObject_GetAttrString(other, "_ip");
        if (!ip_i) { PyErr_Clear(); return 0; }
        unsigned long long uv = PyLong_AsUnsignedLongLong(ip_i);
        Py_DECREF(ip_i);
        if ((uv == (unsigned long long)-1 && PyErr_Occurred()) || uv > 0xFFFFFFFFULL) {
            PyErr_Clear();
            return 0;
        }
        ip = (uint32_t)uv;
    }
    FastIPv4NetObject *self = (FastIPv4NetObject *)self_obj;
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

static int parse_v4_net_like(PyObject *other, uint32_t *out_net, uint32_t *out_mask, uint8_t *out_plen, int *out_is_v6) {
    if (Py_IS_TYPE(other, &FastIPv4NetType)) {
        FastIPv4NetObject *b = (FastIPv4NetObject *)other;
        *out_net = b->net_ip;
        *out_mask = b->netmask;
        *out_plen = b->prefixlen;
        *out_is_v6 = 0;
        return 0;
    }
    if (Py_IS_TYPE(other, &FastIPv6NetType)) {
        *out_is_v6 = 1;
        return 0;
    }
    PyObject *ver = PyObject_GetAttrString(other, "version");
    if (!ver) { PyErr_Clear(); return -1; }
    long v = PyLong_AsLong(ver);
    Py_DECREF(ver);
    if (PyErr_Occurred()) { PyErr_Clear(); return -1; }
    if (v == 6 && PyObject_HasAttrString(other, "prefixlen") && PyObject_HasAttrString(other, "network_address")) {
        *out_is_v6 = 1;
        return 0;
    }
    if (v == 4) {
        PyObject *na = PyObject_GetAttrString(other, "network_address");
        PyObject *pl = PyObject_GetAttrString(other, "prefixlen");
        if (na && pl) {
            uint32_t ip = 0U;
            long pv = PyLong_AsLong(pl);
            int rc = coerce_addr_u32(na, &ip);
            Py_DECREF(na); Py_DECREF(pl);
            if (rc == 0 && !(pv == -1 && PyErr_Occurred()) && pv >= 0 && pv <= 32) {
                uint8_t plen = (uint8_t)pv;
                uint32_t mask = mask_from_prefix(plen);
                *out_net = ip & mask;
                *out_mask = mask;
                *out_plen = plen;
                *out_is_v6 = 0;
                return 0;
            }
        } else {
            Py_XDECREF(na); Py_XDECREF(pl);
        }
        if (PyErr_Occurred()) PyErr_Clear();
    }
    return -1;
}

static PyObject *net_overlaps(PyObject *self_obj, PyObject *other) {
    uint32_t bnet = 0U, bmask = 0U;
    uint8_t bplen = 0;
    int is_v6 = 0;
    if (parse_v4_net_like(other, &bnet, &bmask, &bplen, &is_v6) != 0) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv4Network or IPv6Network");
        return NULL;
    }
    if (is_v6) Py_RETURN_FALSE;
    FastIPv4NetObject *a = (FastIPv4NetObject *)self_obj;
    uint32_t m = a->netmask & bmask;
    return PyBool_FromLong((a->net_ip & m) == (bnet & m));
}

static PyObject *net_subnet_of(PyObject *self_obj, PyObject *other) {
    uint32_t bnet = 0U, bmask = 0U;
    uint8_t bplen = 0;
    int is_v6 = 0;
    if (parse_v4_net_like(other, &bnet, &bmask, &bplen, &is_v6) != 0 || is_v6) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv4Network of the same version");
        return NULL;
    }
    FastIPv4NetObject *a = (FastIPv4NetObject *)self_obj;
    int r = (a->prefixlen >= bplen) && ((a->net_ip & bmask) == bnet);
    return PyBool_FromLong(r);
}

static PyObject *net_supernet_of(PyObject *self_obj, PyObject *other) {
    uint32_t bnet = 0U, bmask = 0U;
    uint8_t bplen = 0;
    int is_v6 = 0;
    if (parse_v4_net_like(other, &bnet, &bmask, &bplen, &is_v6) != 0 || is_v6) {
        PyErr_SetString(PyExc_TypeError, "Expected IPv4Network of the same version");
        return NULL;
    }
    FastIPv4NetObject *a = (FastIPv4NetObject *)self_obj;
    int r = (a->prefixlen <= bplen) && ((bnet & a->netmask) == a->net_ip);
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
static int net4_is_private(uint32_t net_ip, uint32_t bcast) {
    int matched = 0;
    for (int i = 0; i < g_n_priv_nets; i++) {
        if ((net_ip & g_priv_nets[i].mask) == g_priv_nets[i].net &&
            (bcast & g_priv_nets[i].mask) == g_priv_nets[i].net) {
            matched = 1;
            break;
        }
    }
    if (!matched) return 0;
    for (int i = 0; i < g_n_priv_exc; i++) {
        if ((net_ip & g_priv_exc[i].mask) == g_priv_exc[i].net ||
            (bcast & g_priv_exc[i].mask) == g_priv_exc[i].net) {
            return 0;
        }
    }
    return 1;
}
static PyObject *net_get_priv(PyObject *s, void *c) {
    (void)c;
    FastIPv4NetObject *n = (FastIPv4NetObject *)s;
    uint32_t bcast = n->net_ip | (~n->netmask);
    return PyBool_FromLong(net4_is_private(n->net_ip, bcast));
}
static PyObject *net_get_glob(PyObject *s, void *c) {
    (void)c;
    FastIPv4NetObject *n = (FastIPv4NetObject *)s;
    uint32_t bcast = n->net_ip | (~n->netmask);
    int in_cgnat = ((n->net_ip & g_publicnet.mask) == g_publicnet.net) &&
                   ((bcast & g_publicnet.mask) == g_publicnet.net);
    return PyBool_FromLong(!in_cgnat && !net4_is_private(n->net_ip, bcast));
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

/* ---- Module Functions (dual-stack IPv4+IPv6 summarize/collapse & ip_address/ip_network placed after ipv6_lpm.inc) ---- */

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
    (void)self;
    long bits = 0;
    if (PyLong_Check(arg)) {
        bits = PyLong_AsLong(arg);
        if (bits == -1 && PyErr_Occurred()) {
            PyErr_Clear();
            PyErr_SetString(PyExc_ValueError, "Netmask bits must be 0..32");
            return NULL;
        }
    } else if (PyUnicode_Check(arg)) {
        Py_ssize_t len = 0;
        const char *s = PyUnicode_AsUTF8AndSize(arg, &len);
        if (!s) {
            PyErr_Clear();
            PyErr_SetString(PyExc_ValueError, "Invalid netmask bits");
            return NULL;
        }
        if (len <= 0) { PyErr_SetString(PyExc_ValueError, "Invalid netmask bits"); return NULL; }
        for (Py_ssize_t i = 0; i < len; i++) {
            if (s[i] < '0' || s[i] > '9') { PyErr_SetString(PyExc_ValueError, "Invalid netmask bits"); return NULL; }
            bits = bits * 10 + (s[i] - '0');
            if (bits > 32) { PyErr_SetString(PyExc_ValueError, "Netmask bits must be 0..32"); return NULL; }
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
    (void)self;
    PyObject *ip_obj = NULL, *net_obj = NULL;
    if (!PyArg_ParseTuple(args, "OO:address_in_network", &ip_obj, &net_obj)) return NULL;
    uint32_t ip = 0U;
    if (!PyUnicode_Check(ip_obj)) Py_RETURN_FALSE;
    Py_ssize_t ilen = 0;
    const char *is = PyUnicode_AsUTF8AndSize(ip_obj, &ilen);
    if (!is) { PyErr_Clear(); Py_RETURN_FALSE; }
    if (parse_ipv4_ascii(is, ilen, &ip) != 0) Py_RETURN_FALSE;
    uint32_t net_ip = 0U, mask = 0U;
    uint8_t plen = 32;
    if (parse_network_obj(net_obj, 0, &net_ip, &mask, &plen) != 0) {
        PyErr_Clear();
        Py_RETURN_FALSE;
    }
    return PyBool_FromLong((ip & mask) == net_ip);
}

static PyObject *mod_is_valid_cidr(PyObject *self, PyObject *arg) {
    (void)self;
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
    (void)self;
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
            if (!s) {
                PyErr_Clear();
            } else if (parse_ipv4_ascii(s, len, &ip) == 0) {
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

/* =========================================================================
 * Card 18 Fusion: DIR-16-16 O(1) L2-Resident IPv4 Longest-Prefix-Match Table
 * ========================================================================= */

typedef struct {
    uint32_t net;
    uint32_t mask;
    int32_t orig_idx;
    int32_t next;
} FinePrefixRule;

typedef struct {
    uint32_t net;
    uint32_t mask;
    uint8_t plen;
    int32_t orig_idx;
} RawPrefixRule;

typedef struct {
    PyObject_HEAD
    Py_ssize_t n_rules;
    PyObject **values;
    int32_t *default_l1;       /* 65536 entries for /0../16 (256 KB), NULL if empty */
    int32_t *fine_head;        /* 65536 entries for /17../32 (256 KB), NULL if n_fine==0 */
    FinePrefixRule *fine_rules;/* compact /17../32 rules (16 B each), NULL if n_fine==0 */
    Py_ssize_t n_fine;
    PyObject *weakreflist;
} FastPrefixTableObject;

static PyTypeObject FastPrefixTableType;

static inline uint32_t lpm_rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static inline uint64_t lpm_rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static void lpm_sha256_48bytes(const uint8_t msg[48], char out_hex[65]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    memset(w, 0, sizeof(w));
    for (int i = 0; i < 12; ++i) {
        w[i] = ((uint32_t)msg[4 * i] << 24) |
               ((uint32_t)msg[4 * i + 1] << 16) |
               ((uint32_t)msg[4 * i + 2] << 8) |
               (uint32_t)msg[4 * i + 3];
    }
    w[12] = 0x80000000u;
    w[15] = 384u;
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = lpm_rotr32(w[i - 15], 7) ^ lpm_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = lpm_rotr32(w[i - 2], 17) ^ lpm_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = hh + (lpm_rotr32(e, 6) ^ lpm_rotr32(e, 11) ^ lpm_rotr32(e, 25)) + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
        uint32_t t2 = (lpm_rotr32(a, 2) ^ lpm_rotr32(a, 13) ^ lpm_rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 8; ++j) {
            out_hex[i * 8 + j] = HEX[(h[i] >> (28 - 4 * j)) & 0xFu];
        }
    }
    out_hex[64] = '\0';
}

static inline int fast_coerce_addr_u32(PyObject *obj, uint32_t *out) {
    if (PyUnicode_CheckExact(obj) && PyUnicode_IS_COMPACT_ASCII(obj)) {
        const char *s = (const char *)PyUnicode_1BYTE_DATA(obj);
        Py_ssize_t len = PyUnicode_GET_LENGTH(obj);
        if (parse_ipv4_ascii(s, len, out) == 0) return 0;
        PyErr_Format(g_addr_val_err, "Expected 4 octets in %R", obj);
        return -1;
    }
    if (Py_IS_TYPE(obj, &FastIPv4AddrType)) {
        *out = ((FastIPv4AddrObject *)obj)->ip;
        return 0;
    }
    return coerce_addr_u32(obj, out);
}

static PyObject *format_cidr_str(uint32_t net_ip, uint8_t plen) {
    char buf[32];
    Py_ssize_t n = format_ipv4_buf(net_ip, buf);
    buf[n++] = '/';
    if (plen < 10) {
        buf[n++] = (char)('0' + plen);
    } else {
        buf[n++] = (char)('0' + (plen / 10));
        buf[n++] = (char)('0' + (plen % 10));
    }
    return PyUnicode_FromStringAndSize(buf, n);
}

static int cmp_coarse_rule(const void *pa, const void *pb) {
    const RawPrefixRule *a = (const RawPrefixRule *)pa;
    const RawPrefixRule *b = (const RawPrefixRule *)pb;
    if (a->plen != b->plen) return (a->plen < b->plen) ? -1 : 1;
    if (a->orig_idx != b->orig_idx) return (a->orig_idx > b->orig_idx) ? -1 : 1;
    return 0;
}

static int cmp_fine_rule(const void *pa, const void *pb) {
    const RawPrefixRule *a = (const RawPrefixRule *)pa;
    const RawPrefixRule *b = (const RawPrefixRule *)pb;
    if (a->plen != b->plen) return (a->plen > b->plen) ? -1 : 1;
    if (a->orig_idx != b->orig_idx) return (a->orig_idx < b->orig_idx) ? -1 : 1;
    return 0;
}

static inline int32_t ptable_lookup_u32(const FastPrefixTableObject *t, uint32_t ip) {
    if (t->default_l1 == NULL) return -1;
    uint32_t hi = ip >> 16;
    if (t->fine_head != NULL) {
        for (int32_t c = t->fine_head[hi]; c != -1; c = t->fine_rules[c].next) {
            if ((ip & t->fine_rules[c].mask) == t->fine_rules[c].net) {
                return t->fine_rules[c].orig_idx;
            }
        }
    }
    return t->default_l1[hi];
}

static void ptable_clear_internal(FastPrefixTableObject *self) {
    if (self->values != NULL) {
        PyObject **vals = self->values;
        Py_ssize_t n = self->n_rules;
        self->values = NULL;
        self->n_rules = 0;
        for (Py_ssize_t i = 0; i < n; i++) {
            Py_XDECREF(vals[i]);
        }
        PyMem_Free(vals);
    } else {
        self->n_rules = 0;
    }
    if (self->default_l1 != NULL) {
        PyMem_Free(self->default_l1);
        self->default_l1 = NULL;
    }
    if (self->fine_head != NULL) {
        PyMem_Free(self->fine_head);
        self->fine_head = NULL;
    }
    if (self->fine_rules != NULL) {
        PyMem_Free(self->fine_rules);
        self->fine_rules = NULL;
    }
    self->n_fine = 0;
}

static int ptable_build_from_raw(
    FastPrefixTableObject *self,
    RawPrefixRule *raw,
    PyObject **vals,
    Py_ssize_t n_rules
) {
    ptable_clear_internal(self);
    if (n_rules == 0) {
        PyMem_Free(vals);
        return 0;
    }
    int32_t *def_l1 = (int32_t *)PyMem_Malloc(65536U * sizeof(int32_t));
    if (!def_l1) {
        for (Py_ssize_t i = 0; i < n_rules; i++) Py_XDECREF(vals[i]);
        PyMem_Free(vals);
        PyErr_NoMemory();
        return -1;
    }
    for (uint32_t i = 0; i < 65536U; i++) def_l1[i] = -1;

    Py_ssize_t n_coarse = 0, n_fine = 0;
    for (Py_ssize_t i = 0; i < n_rules; i++) {
        if (raw[i].plen <= 16) n_coarse++;
        else n_fine++;
    }

    if (n_coarse > 0) {
        RawPrefixRule *coarse = (RawPrefixRule *)PyMem_Malloc((size_t)n_coarse * sizeof(RawPrefixRule));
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
        qsort(coarse, (size_t)n_coarse, sizeof(RawPrefixRule), cmp_coarse_rule);
        for (Py_ssize_t i = 0; i < n_coarse; i++) {
            uint32_t start = coarse[i].net >> 16;
            uint32_t count = 1U << (16 - coarse[i].plen);
            int32_t idx = coarse[i].orig_idx;
            for (uint32_t k = 0; k < count; k++) {
                def_l1[start + k] = idx;
            }
        }
        PyMem_Free(coarse);
    }

    int32_t *fhead = NULL;
    FinePrefixRule *frules = NULL;
    if (n_fine > 0) {
        fhead = (int32_t *)PyMem_Malloc(65536U * sizeof(int32_t));
        frules = (FinePrefixRule *)PyMem_Malloc((size_t)n_fine * sizeof(FinePrefixRule));
        RawPrefixRule *fine_tmp = (RawPrefixRule *)PyMem_Malloc((size_t)n_fine * sizeof(RawPrefixRule));
        if (!fhead || !frules || !fine_tmp) {
            PyMem_Free(fhead);
            PyMem_Free(frules);
            PyMem_Free(fine_tmp);
            PyMem_Free(def_l1);
            for (Py_ssize_t i = 0; i < n_rules; i++) Py_XDECREF(vals[i]);
            PyMem_Free(vals);
            PyErr_NoMemory();
            return -1;
        }
        for (uint32_t i = 0; i < 65536U; i++) fhead[i] = -1;
        Py_ssize_t fi = 0;
        for (Py_ssize_t i = 0; i < n_rules; i++) {
            if (raw[i].plen > 16) fine_tmp[fi++] = raw[i];
        }
        qsort(fine_tmp, (size_t)n_fine, sizeof(RawPrefixRule), cmp_fine_rule);
        for (Py_ssize_t k = n_fine - 1; k >= 0; k--) {
            uint32_t hi = fine_tmp[k].net >> 16;
            frules[k].net = fine_tmp[k].net;
            frules[k].mask = fine_tmp[k].mask;
            frules[k].orig_idx = fine_tmp[k].orig_idx;
            frules[k].next = fhead[hi];
            fhead[hi] = (int32_t)k;
        }
        PyMem_Free(fine_tmp);
    }

    self->n_rules = n_rules;
    self->values = vals;
    self->default_l1 = def_l1;
    self->fine_head = fhead;
    self->fine_rules = frules;
    self->n_fine = n_fine;
    return 0;
}

static int ptable_load_iterable(FastPrefixTableObject *self, PyObject *rules_obj, int strict, int pairs_mode) {
    if (PyUnicode_Check(rules_obj) || PyBytes_Check(rules_obj)) {
        PyErr_SetString(PyExc_TypeError, "Expected a mapping or iterable of CIDR prefixes, not str/bytes");
        return -1;
    }
    PyObject *iter_src = NULL;
    int is_pairs = pairs_mode;
    if (!is_pairs && rules_obj != NULL) {
        if (PyDict_Check(rules_obj)) {
            iter_src = PyObject_CallMethod(rules_obj, "items", NULL);
            if (!iter_src) return -1;
            is_pairs = 1;
        } else if (PyMapping_Check(rules_obj) && PyObject_HasAttrString(rules_obj, "items")) {
            iter_src = PyObject_CallMethod(rules_obj, "items", NULL);
            if (!iter_src) return -1;
            is_pairs = 1;
        }
    }
    PyObject *it = PyObject_GetIter(iter_src ? iter_src : rules_obj);
    Py_XDECREF(iter_src);
    if (!it) return -1;

    Py_ssize_t cap = 64, n = 0;
    RawPrefixRule *raw = (RawPrefixRule *)PyMem_Malloc((size_t)cap * sizeof(RawPrefixRule));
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
            fast_pair = PySequence_Fast(item, "Expected (cidr, value) pair");
            if (!fast_pair || PySequence_Fast_GET_SIZE(fast_pair) != 2) {
                Py_XDECREF(fast_pair);
                Py_DECREF(item);
                if (!PyErr_Occurred()) {
                    PyErr_SetString(PyExc_ValueError, "Expected (cidr, value) 2-tuple");
                }
                goto fail;
            }
            cidr_obj = PySequence_Fast_GET_ITEM(fast_pair, 0);
            val_obj = PySequence_Fast_GET_ITEM(fast_pair, 1);
            Py_INCREF(val_obj);
        }
        uint32_t net_ip = 0U, mask = 0U;
        uint8_t plen = 32;
        if (parse_network_obj(cidr_obj, strict, &net_ip, &mask, &plen) != 0) {
            Py_XDECREF(val_obj);
            Py_XDECREF(fast_pair);
            Py_DECREF(item);
            goto fail;
        }
        if (!is_pairs) {
            val_obj = format_cidr_str(net_ip, plen);
            if (!val_obj) {
                Py_DECREF(item);
                goto fail;
            }
        }
        Py_XDECREF(fast_pair);
        Py_DECREF(item);

        if (n >= 0x7FFFFFFF) {
            Py_DECREF(val_obj);
            PyErr_SetString(PyExc_OverflowError, "IPv4PrefixTable supports at most 2^31-1 rules");
            goto fail;
        }
        if (n == cap) {
            Py_ssize_t ncap = cap * 2;
            RawPrefixRule *nraw = (RawPrefixRule *)PyMem_Realloc(raw, (size_t)ncap * sizeof(RawPrefixRule));
            if (!nraw) { Py_DECREF(val_obj); PyErr_NoMemory(); goto fail; }
            raw = nraw;
            PyObject **nvals = (PyObject **)PyMem_Realloc(vals, (size_t)ncap * sizeof(PyObject *));
            if (!nvals) { Py_DECREF(val_obj); PyErr_NoMemory(); goto fail; }
            vals = nvals;
            cap = ncap;
        }
        raw[n].net = net_ip;
        raw[n].mask = mask;
        raw[n].plen = plen;
        raw[n].orig_idx = (int32_t)n;
        vals[n] = val_obj;
        n++;
    }
    Py_DECREF(it);
    if (PyErr_Occurred()) goto fail_no_it;

    int rc = ptable_build_from_raw(self, raw, vals, n);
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

static int ptable_init(FastPrefixTableObject *self, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"rules", "strict", NULL};
    PyObject *rules = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "|Op:IPv4PrefixTable", kwlist, &rules, &strict)) {
        return -1;
    }
    if (rules == NULL) {
        ptable_clear_internal(self);
        return 0;
    }
    return ptable_load_iterable(self, rules, strict, 0);
}

static PyObject *ptable_from_items(PyObject *cls, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"items", "strict", NULL};
    PyObject *items = NULL;
    int strict = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:from_items", kwlist, &items, &strict)) {
        return NULL;
    }
    PyTypeObject *tp = (PyTypeObject *)cls;
    FastPrefixTableObject *obj = (FastPrefixTableObject *)tp->tp_alloc(tp, 0);
    if (!obj) return NULL;
    if (ptable_load_iterable(obj, items, strict, 1) != 0) {
        Py_DECREF(obj);
        return NULL;
    }
    return (PyObject *)obj;
}

static int ptable_traverse(FastPrefixTableObject *self, visitproc visit, void *arg) {
    if (self->values != NULL) {
        for (Py_ssize_t i = 0; i < self->n_rules; i++) {
            Py_VISIT(self->values[i]);
        }
    }
    return 0;
}

static int ptable_clear(FastPrefixTableObject *self) {
    ptable_clear_internal(self);
    return 0;
}

static void ptable_dealloc(FastPrefixTableObject *self) {
    PyObject_GC_UnTrack(self);
    if (self->weakreflist != NULL) {
        PyObject_ClearWeakRefs((PyObject *)self);
    }
    ptable_clear_internal(self);
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static Py_ssize_t ptable_len(FastPrefixTableObject *self) {
    return self->n_rules;
}

static int ptable_contains(FastPrefixTableObject *self, PyObject *key) {
    uint32_t ip = 0U;
    if (fast_coerce_addr_u32(key, &ip) != 0) {
        PyErr_Clear();
        return 0;
    }
    return ptable_lookup_u32(self, ip) >= 0 ? 1 : 0;
}

static PyObject *ptable_subscript(FastPrefixTableObject *self, PyObject *key) {
    uint32_t ip = 0U;
    if (fast_coerce_addr_u32(key, &ip) != 0) return NULL;
    int32_t idx = ptable_lookup_u32(self, ip);
    if (idx < 0) {
        PyErr_SetObject(PyExc_KeyError, key);
        return NULL;
    }
    PyObject *val = self->values[idx];
    Py_INCREF(val);
    return val;
}

static PyObject *ptable_lookup_fast(FastPrefixTableObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs < 1 || nargs > 2) {
        PyErr_SetString(PyExc_TypeError, "lookup() takes 1 or 2 positional arguments");
        return NULL;
    }
    PyObject *def = (nargs == 2) ? args[1] : Py_None;
    uint32_t ip = 0U;
    if (fast_coerce_addr_u32(args[0], &ip) != 0) return NULL;
    int32_t idx = ptable_lookup_u32(self, ip);
    PyObject *res = (idx >= 0) ? self->values[idx] : def;
    Py_INCREF(res);
    return res;
}

static PyObject *ptable_lookup_index(FastPrefixTableObject *self, PyObject *arg) {
    uint32_t ip = 0U;
    if (fast_coerce_addr_u32(arg, &ip) != 0) return NULL;
    return PyLong_FromLong((long)ptable_lookup_u32(self, ip));
}

static PyObject *ptable_batch_lookup(FastPrefixTableObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs < 1 || nargs > 2) {
        PyErr_SetString(PyExc_TypeError, "batch_lookup() takes 1 or 2 positional arguments");
        return NULL;
    }
    PyObject *def = (nargs == 2) ? args[1] : Py_None;
    PyObject *fast = PySequence_Fast(args[0], "Expected sequence of IPv4 addresses");
    if (!fast) return NULL;
    Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject **items = PySequence_Fast_ITEMS(fast);
    PyObject *out = PyList_New(n);
    if (!out) { Py_DECREF(fast); return NULL; }
    for (Py_ssize_t i = 0; i < n; i++) {
        uint32_t ip = 0U;
        if (fast_coerce_addr_u32(items[i], &ip) != 0) {
            Py_DECREF(out); Py_DECREF(fast);
            return NULL;
        }
        int32_t idx = ptable_lookup_u32(self, ip);
        PyObject *res = (idx >= 0) ? self->values[idx] : def;
        Py_INCREF(res);
        PyList_SET_ITEM(out, i, res);
    }
    Py_DECREF(fast);
    return out;
}

static PyObject *ptable_batch_lookup_indices(FastPrefixTableObject *self, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"ips", "ignore_invalid", NULL};
    PyObject *seq = NULL;
    int ignore_invalid = 0;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p:batch_lookup_indices", kwlist, &seq, &ignore_invalid)) {
        return NULL;
    }
    PyObject *fast = PySequence_Fast(seq, "Expected sequence of IPv4 addresses");
    if (!fast) return NULL;
    Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject **items = PySequence_Fast_ITEMS(fast);
    PyObject *out = PyList_New(n);
    if (!out) { Py_DECREF(fast); return NULL; }
    for (Py_ssize_t i = 0; i < n; i++) {
        uint32_t ip = 0U;
        int32_t idx = -1;
        if (fast_coerce_addr_u32(items[i], &ip) != 0) {
            if (!ignore_invalid) {
                Py_DECREF(out); Py_DECREF(fast);
                return NULL;
            }
            PyErr_Clear();
            idx = -1;
        } else {
            idx = ptable_lookup_u32(self, ip);
        }
        PyObject *num = PyLong_FromLong((long)idx);
        if (!num) { Py_DECREF(out); Py_DECREF(fast); return NULL; }
        PyList_SET_ITEM(out, i, num);
    }
    Py_DECREF(fast);
    return out;
}

static PyObject *ptable_get_rule_count(FastPrefixTableObject *self, void *closure) {
    (void)closure;
    return PyLong_FromSsize_t(self->n_rules);
}

static PyObject *ptable_get_fine_rule_count(FastPrefixTableObject *self, void *closure) {
    (void)closure;
    return PyLong_FromSsize_t(self->n_fine);
}

static PyObject *ptable_repr(FastPrefixTableObject *self) {
    return PyUnicode_FromFormat("IPv4PrefixTable(rules=%zd, fine_rules=%zd)", self->n_rules, self->n_fine);
}

static PySequenceMethods ptable_as_sequence = {
    .sq_length = (lenfunc)ptable_len,
    .sq_contains = (objobjproc)ptable_contains,
};

static PyMappingMethods ptable_as_mapping = {
    .mp_length = (lenfunc)ptable_len,
    .mp_subscript = (binaryfunc)ptable_subscript,
};

static PyGetSetDef ptable_getset[] = {
    {"rule_count", (getter)ptable_get_rule_count, NULL, NULL, NULL},
    {"fine_rule_count", (getter)ptable_get_fine_rule_count, NULL, NULL, NULL},
    {NULL, NULL, NULL, NULL, NULL}
};

static PyMethodDef ptable_methods[] = {
    {"from_items", (PyCFunction)ptable_from_items, METH_VARARGS | METH_KEYWORDS | METH_CLASS, NULL},
    {"lookup", (PyCFunction)ptable_lookup_fast, METH_FASTCALL, NULL},
    {"get", (PyCFunction)ptable_lookup_fast, METH_FASTCALL, NULL},
    {"lookup_index", (PyCFunction)ptable_lookup_index, METH_O, NULL},
    {"batch_lookup", (PyCFunction)ptable_batch_lookup, METH_FASTCALL, NULL},
    {"batch_lookup_indices", (PyCFunction)ptable_batch_lookup_indices, METH_VARARGS | METH_KEYWORDS, NULL},
    {NULL, NULL, 0, NULL}
};

static PyTypeObject FastPrefixTableType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fast_ipaddress.IPv4PrefixTable",
    .tp_basicsize = sizeof(FastPrefixTableObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)ptable_dealloc,
    .tp_repr = (reprfunc)ptable_repr,
    .tp_as_sequence = &ptable_as_sequence,
    .tp_as_mapping = &ptable_as_mapping,
    .tp_flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC,
    .tp_doc = "L2-cache-resident DIR-16-16 O(1) IPv4 Longest-Prefix-Match routing table",
    .tp_traverse = (traverseproc)ptable_traverse,
    .tp_clear = (inquiry)ptable_clear,
    .tp_weaklistoffset = offsetof(FastPrefixTableObject, weakreflist),
    .tp_methods = ptable_methods,
    .tp_getset = ptable_getset,
    .tp_init = (initproc)ptable_init,
    .tp_new = PyType_GenericNew,
};

static PyObject *mod_lpm_batch(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *co = NULL, *qo = NULL;
    if (!PyArg_ParseTuple(args, "OO:lpm_batch", &co, &qo)) return NULL;
    PyObject *cfast = PySequence_Fast(co, "Expected sequence of CIDRs");
    if (!cfast) return NULL;
    PyObject *qfast = PySequence_Fast(qo, "Expected sequence of query IPs");
    if (!qfast) { Py_DECREF(cfast); return NULL; }

    Py_ssize_t nr = PySequence_Fast_GET_SIZE(cfast);
    if (nr >= 0x7FFFFFFF) {
        Py_DECREF(cfast); Py_DECREF(qfast);
        PyErr_SetString(PyExc_OverflowError, "lpm_batch supports at most 2^31-1 rules");
        return NULL;
    }
    PyObject **citems = PySequence_Fast_ITEMS(cfast);
    RawPrefixRule *raw = (RawPrefixRule *)PyMem_Malloc((size_t)(nr > 0 ? nr : 1) * sizeof(RawPrefixRule));
    uint8_t *plens = (uint8_t *)PyMem_Malloc((size_t)(nr > 0 ? nr : 1) * sizeof(uint8_t));
    if (!raw || !plens) {
        PyMem_Free(raw); PyMem_Free(plens); Py_DECREF(cfast); Py_DECREF(qfast);
        return PyErr_NoMemory();
    }
    for (Py_ssize_t r = 0; r < nr; r++) {
        uint32_t net_ip = 0U, mask = 0U;
        uint8_t plen = 32;
        if (parse_network_obj(citems[r], 1, &net_ip, &mask, &plen) != 0) {
            PyMem_Free(raw); PyMem_Free(plens); Py_DECREF(cfast); Py_DECREF(qfast);
            return NULL;
        }
        raw[r].net = net_ip;
        raw[r].mask = mask;
        raw[r].plen = plen;
        raw[r].orig_idx = (int32_t)r;
        plens[r] = plen;
    }

    FastPrefixTableObject tmp;
    memset(&tmp, 0, sizeof(tmp));
    PyObject **dummy_vals = (PyObject **)PyMem_Malloc((size_t)(nr > 0 ? nr : 1) * sizeof(PyObject *));
    if (!dummy_vals) {
        PyMem_Free(raw); PyMem_Free(plens); Py_DECREF(cfast); Py_DECREF(qfast);
        return PyErr_NoMemory();
    }
    for (Py_ssize_t r = 0; r < nr; r++) { Py_INCREF(Py_None); dummy_vals[r] = Py_None; }
    if (ptable_build_from_raw(&tmp, raw, dummy_vals, nr) != 0) {
        PyMem_Free(raw); PyMem_Free(plens); Py_DECREF(cfast); Py_DECREF(qfast);
        return NULL;
    }
    PyMem_Free(raw);

    Py_ssize_t nq = PySequence_Fast_GET_SIZE(qfast);
    PyObject **qitems = PySequence_Fast_ITEMS(qfast);
    uint64_t vc = 0, ic = 0, rfc = 0, lb = 0, mc = 0;
    uint64_t chk = 0x9E3779B97F4A7C15ULL;
    for (Py_ssize_t q = 0; q < nq; q++) {
        PyObject *item = qitems[q];
        uint32_t ip = 0U;
        int valid = 0;
        if (PyUnicode_Check(item)) {
            Py_ssize_t sl = 0;
            const char *s = NULL;
            if (PyUnicode_IS_COMPACT_ASCII(item)) {
                s = (const char *)PyUnicode_1BYTE_DATA(item);
                sl = PyUnicode_GET_LENGTH(item);
            } else {
                s = PyUnicode_AsUTF8AndSize(item, &sl);
                if (!s) PyErr_Clear();
            }
            if (s && parse_ipv4_ascii(s, sl, &ip) == 0) valid = 1;
        }
        uint64_t ev;
        if (!valid) {
            ++ic;
            ev = 0xDEAD000000000000ULL ^ (uint64_t)q;
        } else {
            ++vc;
            int is1918 = ((ip & 0xFF000000u) == 0x0A000000u) ||
                         ((ip & 0xFFF00000u) == 0xAC100000u) ||
                         ((ip & 0xFFFF0000u) == 0xC0A80000u);
            int islb = (ip & 0xFF000000u) == 0x7F000000u;
            rfc += (uint64_t)is1918;
            lb += (uint64_t)islb;
            int32_t bi = ptable_lookup_u32(&tmp, ip);
            int16_t bp = (bi >= 0) ? (int16_t)plens[bi] : (int16_t)-1;
            if (bi >= 0) ++mc;
            uint64_t flags = 1ULL | (is1918 ? 2ULL : 0ULL) | (islb ? 4ULL : 0ULL);
            ev = (uint64_t)ip |
                 ((uint64_t)((uint32_t)(bi + 1) & 0xFFFFu) << 32) |
                 ((uint64_t)((uint32_t)(bp + 1) & 0xFFu) << 48) |
                 (flags << 56);
        }
        chk = lpm_rotl64(chk ^ ev, 13) * 0xBF58476D1CE4E5B9ULL + (uint64_t)q;
    }

    ptable_clear_internal(&tmp);
    PyMem_Free(plens);
    Py_DECREF(cfast);
    Py_DECREF(qfast);

    uint8_t msg[48];
    uint64_t vals6[6] = {vc, ic, rfc, lb, mc, chk};
    char hex[65];
    for (int w = 0; w < 6; w++) {
        for (int b = 0; b < 8; b++) {
            msg[w * 8 + b] = (uint8_t)((vals6[w] >> (8 * b)) & 0xFFu);
        }
    }
    lpm_sha256_48bytes(msg, hex);
    return Py_BuildValue(
        "{s:K,s:K,s:K,s:K,s:K,s:K,s:s}",
        "valid_count", (unsigned long long)vc,
        "invalid_count", (unsigned long long)ic,
        "rfc1918_count", (unsigned long long)rfc,
        "loopback_count", (unsigned long long)lb,
        "matched_count", (unsigned long long)mc,
        "checksum_u64", (unsigned long long)chk,
        "digest_sha256", hex
    );
}

#include "ipv6_lpm.inc"

static inline uint8_t ctz_u64_nonzero(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint8_t)__builtin_ctzll(x);
#else
    uint8_t n = 0;
    while ((x & 1ULL) == 0ULL) {
        n++;
        x >>= 1;
    }
    return n;
#endif
}

static int extract_addr_for_summarize(PyObject *obj, int *out_ver, uint32_t *out_v4, U128 *out_v6) {
    if (Py_IS_TYPE(obj, &FastIPv4AddrType)) {
        *out_ver = 4;
        *out_v4 = ((FastIPv4AddrObject *)obj)->ip;
        return 0;
    }
    if (Py_IS_TYPE(obj, &FastIPv6AddrType)) {
        *out_ver = 6;
        *out_v6 = ((FastIPv6AddrObject *)obj)->ip;
        return 0;
    }
    PyObject *ver = PyObject_GetAttrString(obj, "version");
    if (ver) {
        long v = PyLong_AsLong(ver);
        Py_DECREF(ver);
        if (!PyErr_Occurred() && !PyObject_HasAttrString(obj, "prefixlen")) {
            if (v == 4 && coerce_addr_u32(obj, out_v4) == 0) {
                *out_ver = 4;
                return 0;
            }
            if (v == 6 && coerce_addr6_u128(obj, out_v6) == 0) {
                *out_ver = 6;
                return 0;
            }
        }
    }
    PyErr_Clear();
    PyErr_Format(PyExc_TypeError, "first and last must be IP addresses, got %R", obj);
    return -1;
}

static PyObject *mod_summarize_range(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *first_obj = NULL, *last_obj = NULL;
    if (!PyArg_ParseTuple(args, "OO:summarize_address_range", &first_obj, &last_obj)) return NULL;
    int v1 = 0, v2 = 0;
    uint32_t f4 = 0U, l4 = 0U;
    U128 f6 = {0ULL, 0ULL}, l6 = {0ULL, 0ULL};
    if (extract_addr_for_summarize(first_obj, &v1, &f4, &f6) != 0) return NULL;
    if (extract_addr_for_summarize(last_obj, &v2, &l4, &l6) != 0) return NULL;
    if (v1 != v2) {
        PyErr_Format(PyExc_TypeError, "%R and %R are not of the same version", first_obj, last_obj);
        return NULL;
    }
    PyObject *out = PyList_New(0);
    if (!out) return NULL;
    if (v1 == 4) {
        if (f4 > l4) {
            Py_DECREF(out);
            PyErr_Format(PyExc_ValueError, "%R must be <= %R", first_obj, last_obj);
            return NULL;
        }
        uint64_t cur = (uint64_t)f4;
        uint64_t end = (uint64_t)l4;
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
    /* v1 == 6 */
    if (u128_cmp(f6, l6) > 0) {
        Py_DECREF(out);
        PyErr_Format(PyExc_ValueError, "%R must be <= %R", first_obj, last_obj);
        return NULL;
    }
    if (f6.hi == 0ULL && f6.lo == 0ULL && l6.hi == ~0ULL && l6.lo == ~0ULL) {
        U128 z = {0ULL, 0ULL};
        PyObject *net = make_net6_obj(z, z, 0);
        if (!net || PyList_Append(out, net) < 0) {
            Py_XDECREF(net); Py_DECREF(out);
            return NULL;
        }
        Py_DECREF(net);
        return out;
    }
    U128 cur = f6;
    U128 end = l6;
    for (;;) {
        int tz;
        if (cur.lo != 0ULL) {
            tz = (int)ctz_u64_nonzero(cur.lo);
        } else if (cur.hi != 0ULL) {
            tz = 64 + (int)ctz_u64_nonzero(cur.hi);
        } else {
            tz = 128;
        }
        uint64_t borrow = (end.lo < cur.lo) ? 1ULL : 0ULL;
        U128 diff = {end.hi - cur.hi - borrow, end.lo - cur.lo};
        int nbits = 0;
        U128 sub_used = {0ULL, 0ULL};
        while (nbits < tz && nbits < 127) {
            int next_b = nbits + 1;
            U128 cand;
            if (next_b < 64) {
                cand.hi = 0ULL;
                cand.lo = (1ULL << next_b) - 1ULL;
            } else {
                cand.hi = (1ULL << (next_b - 64)) - 1ULL;
                cand.lo = ~0ULL;
            }
            if (u128_cmp(cand, diff) <= 0) {
                nbits = next_b;
                sub_used = cand;
            } else {
                break;
            }
        }
        uint8_t plen = (uint8_t)(128 - nbits);
        U128 mask = {g_v6_mask_hi[plen], g_v6_mask_lo[plen]};
        PyObject *net = make_net6_obj(cur, mask, plen);
        if (!net || PyList_Append(out, net) < 0) {
            Py_XDECREF(net); Py_DECREF(out);
            return NULL;
        }
        Py_DECREF(net);
        if (u128_eq(sub_used, diff)) break;
        if (nbits < 64) {
            uint64_t add_lo = 1ULL << nbits;
            uint64_t new_lo = cur.lo + add_lo;
            uint64_t carry = (new_lo < cur.lo) ? 1ULL : 0ULL;
            cur.lo = new_lo;
            cur.hi += carry;
        } else {
            cur.hi += (1ULL << (nbits - 64));
        }
    }
    return out;
}

typedef struct {
    uint32_t net;
    uint8_t plen;
} NetItem;

typedef struct {
    U128 net;
    uint8_t plen;
} Net6Item;

static int cmp_net_item(const void *pa, const void *pb) {
    const NetItem *a = (const NetItem *)pa;
    const NetItem *b = (const NetItem *)pb;
    if (a->net != b->net) return (a->net < b->net) ? -1 : 1;
    if (a->plen != b->plen) return (a->plen < b->plen) ? -1 : 1;
    return 0;
}

static int cmp_net6_item(const void *pa, const void *pb) {
    const Net6Item *a = (const Net6Item *)pa;
    const Net6Item *b = (const Net6Item *)pb;
    int c = u128_cmp(a->net, b->net);
    if (c != 0) return c;
    if (a->plen != b->plen) return (a->plen < b->plen) ? -1 : 1;
    return 0;
}

static PyObject *mod_collapse_addresses(PyObject *self, PyObject *seq) {
    (void)self;
    PyObject *it = PyObject_GetIter(seq);
    if (!it) return NULL;
    Py_ssize_t cap = 16, n = 0;
    int ver_mode = 0; /* 0 = undecided, 4 = IPv4, 6 = IPv6 */
    NetItem *arr4 = NULL;
    Net6Item *arr6 = NULL;
    PyObject *item = NULL;
    while ((item = PyIter_Next(it)) != NULL) {
        int item_ver = 0;
        uint32_t net4 = 0U, mask4 = 0U;
        U128 net6 = {0ULL, 0ULL}, mask6 = {0ULL, 0ULL};
        uint8_t plen = 0;

        if (Py_IS_TYPE(item, &FastIPv4NetType)) {
            item_ver = 4;
            FastIPv4NetObject *fn4 = (FastIPv4NetObject *)item;
            net4 = fn4->net_ip;
            plen = fn4->prefixlen;
        } else if (Py_IS_TYPE(item, &FastIPv4AddrType)) {
            item_ver = 4;
            net4 = ((FastIPv4AddrObject *)item)->ip;
            plen = 32;
        } else if (Py_IS_TYPE(item, &FastIPv6NetType)) {
            item_ver = 6;
            FastIPv6NetObject *fn6 = (FastIPv6NetObject *)item;
            net6 = fn6->net;
            plen = fn6->plen;
        } else if (Py_IS_TYPE(item, &FastIPv6AddrType)) {
            item_ver = 6;
            net6 = ((FastIPv6AddrObject *)item)->ip;
            plen = 128;
        } else {
            PyObject *vo = PyObject_GetAttrString(item, "version");
            if (vo) {
                long lv = PyLong_AsLong(vo);
                Py_DECREF(vo);
                if (!PyErr_Occurred() && lv == 4) {
                    if (parse_network_obj(item, 1, &net4, &mask4, &plen) == 0) {
                        item_ver = 4;
                    } else {
                        goto fail_item;
                    }
                } else if (!PyErr_Occurred() && lv == 6) {
                    if (parse_network6_obj(item, 1, &net6, &mask6, &plen) == 0) {
                        item_ver = 6;
                    } else {
                        goto fail_item;
                    }
                }
            } else {
                PyErr_Clear();
            }
            if (item_ver == 0) {
                if (parse_network_obj(item, 1, &net4, &mask4, &plen) == 0) {
                    item_ver = 4;
                } else {
                    goto fail_item;
                }
            }
        }

        if (ver_mode == 0) {
            ver_mode = item_ver;
            if (ver_mode == 4) {
                arr4 = (NetItem *)PyMem_Malloc((size_t)cap * sizeof(NetItem));
                if (!arr4) { PyErr_NoMemory(); goto fail_item; }
            } else {
                arr6 = (Net6Item *)PyMem_Malloc((size_t)cap * sizeof(Net6Item));
                if (!arr6) { PyErr_NoMemory(); goto fail_item; }
            }
        } else if (ver_mode != item_ver) {
            PyErr_Format(PyExc_TypeError, "%R is not of the same IP version", item);
            goto fail_item;
        }

        Py_DECREF(item);
        item = NULL;
        if (n == cap) {
            cap *= 2;
            if (ver_mode == 4) {
                NetItem *nb = (NetItem *)PyMem_Realloc(arr4, (size_t)cap * sizeof(NetItem));
                if (!nb) { PyErr_NoMemory(); goto fail_loop; }
                arr4 = nb;
            } else {
                Net6Item *nb = (Net6Item *)PyMem_Realloc(arr6, (size_t)cap * sizeof(Net6Item));
                if (!nb) { PyErr_NoMemory(); goto fail_loop; }
                arr6 = nb;
            }
        }
        if (ver_mode == 4) {
            arr4[n].net = net4;
            arr4[n].plen = plen;
        } else {
            arr6[n].net = net6;
            arr6[n].plen = plen;
        }
        n++;
        continue;

fail_item:
        Py_DECREF(item);
fail_loop:
        Py_DECREF(it);
        PyMem_Free(arr4);
        PyMem_Free(arr6);
        return NULL;
    }
    Py_DECREF(it);
    if (PyErr_Occurred()) {
        PyMem_Free(arr4);
        PyMem_Free(arr6);
        return NULL;
    }
    if (n == 0) {
        PyMem_Free(arr4);
        PyMem_Free(arr6);
        return PyList_New(0);
    }

    if (ver_mode == 4) {
        qsort(arr4, (size_t)n, sizeof(NetItem), cmp_net_item);
        NetItem *stk = (NetItem *)PyMem_Malloc((size_t)n * sizeof(NetItem));
        if (!stk) { PyMem_Free(arr4); return PyErr_NoMemory(); }
        Py_ssize_t top = 0;
        for (Py_ssize_t i = 0; i < n; i++) {
            NetItem cur = arr4[i];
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
        if (!out) { PyMem_Free(arr4); PyMem_Free(stk); return NULL; }
        for (Py_ssize_t i = 0; i < top; i++) {
            PyObject *no = make_net_obj(stk[i].net, mask_from_prefix(stk[i].plen), stk[i].plen);
            if (!no) { Py_DECREF(out); PyMem_Free(arr4); PyMem_Free(stk); return NULL; }
            PyList_SET_ITEM(out, i, no);
        }
        PyMem_Free(arr4);
        PyMem_Free(stk);
        return out;
    }

    /* ver_mode == 6 */
    qsort(arr6, (size_t)n, sizeof(Net6Item), cmp_net6_item);
    Net6Item *stk6 = (Net6Item *)PyMem_Malloc((size_t)n * sizeof(Net6Item));
    if (!stk6) { PyMem_Free(arr6); return PyErr_NoMemory(); }
    Py_ssize_t top6 = 0;
    for (Py_ssize_t i = 0; i < n; i++) {
        Net6Item cur = arr6[i];
        if (top6 > 0) {
            Net6Item prev = stk6[top6 - 1];
            if (cur.plen >= prev.plen &&
                (cur.net.hi & g_v6_mask_hi[prev.plen]) == prev.net.hi &&
                (cur.net.lo & g_v6_mask_lo[prev.plen]) == prev.net.lo) {
                continue;
            }
        }
        stk6[top6++] = cur;
        while (top6 >= 2) {
            Net6Item b = stk6[top6 - 1];
            Net6Item a = stk6[top6 - 2];
            if (a.plen != b.plen || a.plen == 0) break;
            int bit_pos = 128 - (int)a.plen;
            U128 bit = (bit_pos < 64)
                ? (U128){0ULL, 1ULL << bit_pos}
                : (U128){1ULL << (bit_pos - 64), 0ULL};
            if ((a.net.hi ^ bit.hi) == b.net.hi &&
                (a.net.lo ^ bit.lo) == b.net.lo &&
                (a.net.hi & bit.hi) == 0ULL &&
                (a.net.lo & bit.lo) == 0ULL) {
                stk6[top6 - 2].plen = (uint8_t)(a.plen - 1);
                top6--;
            } else {
                break;
            }
        }
    }
    PyObject *out6 = PyList_New(top6);
    if (!out6) { PyMem_Free(arr6); PyMem_Free(stk6); return NULL; }
    for (Py_ssize_t i = 0; i < top6; i++) {
        uint8_t pl = stk6[i].plen;
        U128 m6 = {g_v6_mask_hi[pl], g_v6_mask_lo[pl]};
        PyObject *no = make_net6_obj(stk6[i].net, m6, pl);
        if (!no) { Py_DECREF(out6); PyMem_Free(arr6); PyMem_Free(stk6); return NULL; }
        PyList_SET_ITEM(out6, i, no);
    }
    PyMem_Free(arr6);
    PyMem_Free(stk6);
    return out6;
}

static PyMethodDef omega_methods[] = {
    {"ip_address", mod_ip_address_dual, METH_O, NULL},
    {"ip_network", (PyCFunction)mod_ip_network_dual, METH_VARARGS | METH_KEYWORDS, NULL},
    {"summarize_address_range", mod_summarize_range, METH_VARARGS, NULL},
    {"collapse_addresses", mod_collapse_addresses, METH_O, NULL},
    {"is_ipv4_address", mod_is_ipv4_address, METH_O, NULL},
    {"is_ipv6_address", mod_is_ipv6_address, METH_O, NULL},
    {"dotted_netmask", mod_dotted_netmask, METH_O, NULL},
    {"address_in_network", mod_address_in_network, METH_VARARGS, NULL},
    {"is_valid_cidr", mod_is_valid_cidr, METH_O, NULL},
    {"batch_is_private", mod_batch_is_private, METH_O, NULL},
    {"lpm_batch", mod_lpm_batch, METH_VARARGS, NULL},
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
    if (init_v6_constants_from_stdlib() != 0) return NULL;
    if (PyType_Ready(&FastIPv4AddrType) < 0) return NULL;
    if (PyType_Ready(&FastIPv4NetType) < 0) return NULL;
    if (PyType_Ready(&FastPrefixTableType) < 0) return NULL;
    if (PyType_Ready(&FastIPv6AddrType) < 0) return NULL;
    if (PyType_Ready(&FastIPv6NetType) < 0) return NULL;
    if (PyType_Ready(&FastIPv6PrefixTableType) < 0) return NULL;
    PyObject *m = PyModule_Create(&omega_module);
    if (!m) return NULL;
    Py_INCREF(&FastIPv4AddrType);
    PyModule_AddObject(m, "IPv4Address", (PyObject *)&FastIPv4AddrType);
    Py_INCREF(&FastIPv4NetType);
    PyModule_AddObject(m, "IPv4Network", (PyObject *)&FastIPv4NetType);
    Py_INCREF(&FastPrefixTableType);
    PyModule_AddObject(m, "IPv4PrefixTable", (PyObject *)&FastPrefixTableType);
    Py_INCREF(&FastIPv6AddrType);
    PyModule_AddObject(m, "IPv6Address", (PyObject *)&FastIPv6AddrType);
    Py_INCREF(&FastIPv6NetType);
    PyModule_AddObject(m, "IPv6Network", (PyObject *)&FastIPv6NetType);
    Py_INCREF(&FastIPv6PrefixTableType);
    PyModule_AddObject(m, "IPv6PrefixTable", (PyObject *)&FastIPv6PrefixTableType);
    Py_INCREF(g_addr_val_err);
    PyModule_AddObject(m, "AddressValueError", g_addr_val_err);
    Py_INCREF(g_netmask_val_err);
    PyModule_AddObject(m, "NetmaskValueError", g_netmask_val_err);
    return m;
}
