/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * NIST CAVP `.rsp` parser/writer (pq-crystals/Kyber convention).
 */
#include "kat_rsp.h"
#include <string.h>
#include <ctype.h>
#include <stdlib.h>

static int read_line(FILE *fp, char *buf, size_t buflen)
{
    if (!fgets(buf, (int)buflen, fp)) return 0;
    /* Strip trailing newline / CR. */
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    return 1;
}

/* Parse "field = value", returning value pointer or NULL. */
static const char *parse_field(const char *line, const char *expected_name)
{
    size_t nl = strlen(expected_name);
    if (strncmp(line, expected_name, nl) != 0) return NULL;
    const char *p = line + nl;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '=') return NULL;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static int hex_decode(const char *hex, uint8_t *out, size_t out_max, size_t *out_len)
{
    size_t n = strlen(hex);
    if (n & 1) return -1;
    size_t bytes = n / 2;
    if (bytes > out_max) return -1;
    for (size_t i = 0; i < bytes; i++) {
        unsigned int v;
        if (sscanf(&hex[2 * i], "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    *out_len = bytes;
    return 0;
}

static void hex_encode(FILE *fp, const uint8_t *b, size_t n)
{
    static const char H[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) {
        fputc(H[b[i] >> 4],   fp);
        fputc(H[b[i] & 0x0F], fp);
    }
}

int pqcmcu_kat_read(FILE *fp, pqcmcu_kat_record_t *rec)
{
    char line[8192];
    const char *val;

    /* Skip blanks and comments until we find 'count = N'. */
    for (;;) {
        if (!read_line(fp, line, sizeof(line))) return 0;
        /* Skip blank lines and comments. */
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == 0 || *p == '#') continue;
        val = parse_field(line, "count");
        if (val) { rec->count = (int)strtol(val, NULL, 10); break; }
        /* Unrecognised non-blank line before "count": parse error. */
        return -1;
    }
    if (!read_line(fp, line, sizeof(line)) ||
        !(val = parse_field(line, "seed")) ||
        hex_decode(val, rec->seed, 48, &(size_t){0}) != 0) return -1;

    if (!read_line(fp, line, sizeof(line)) ||
        !(val = parse_field(line, "pk")) ||
        hex_decode(val, rec->pk, sizeof(rec->pk), &rec->pk_len) != 0) return -1;

    if (!read_line(fp, line, sizeof(line)) ||
        !(val = parse_field(line, "sk")) ||
        hex_decode(val, rec->sk, sizeof(rec->sk), &rec->sk_len) != 0) return -1;

    if (!read_line(fp, line, sizeof(line)) ||
        !(val = parse_field(line, "ct")) ||
        hex_decode(val, rec->ct, sizeof(rec->ct), &rec->ct_len) != 0) return -1;

    if (!read_line(fp, line, sizeof(line)) ||
        !(val = parse_field(line, "ss")) ||
        hex_decode(val, rec->ss, sizeof(rec->ss), &rec->ss_len) != 0) return -1;

    return 1;
}

void pqcmcu_kat_write(FILE *fp, const pqcmcu_kat_record_t *rec)
{
    fprintf(fp, "count = %d\n", rec->count);
    fprintf(fp, "seed = "); hex_encode(fp, rec->seed, 48);            fputc('\n', fp);
    fprintf(fp, "pk = ");   hex_encode(fp, rec->pk,   rec->pk_len);   fputc('\n', fp);
    fprintf(fp, "sk = ");   hex_encode(fp, rec->sk,   rec->sk_len);   fputc('\n', fp);
    fprintf(fp, "ct = ");   hex_encode(fp, rec->ct,   rec->ct_len);   fputc('\n', fp);
    fprintf(fp, "ss = ");   hex_encode(fp, rec->ss,   rec->ss_len);   fputc('\n', fp);
    fputc('\n', fp);
}
