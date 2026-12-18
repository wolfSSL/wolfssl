/* fips_reloc_tool.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* Build host helper for the FIPS in-core integrity check of the FreeBSD
 * kernel module. It is not part of the module.
 *
 * The integrity check hashes the module's code between wolfCrypt_FIPS_first
 * and wolfCrypt_FIPS_last, and its read-only data between
 * wolfCrypt_FIPS_ro_start and wolfCrypt_FIPS_ro_end. The kernel linker
 * patches load addresses into both when it loads the module, so the raw bytes
 * differ for every load address.
 *
 *   fips_reloc_tool table module.ko
 *       Print C source for the tables of relocations inside the two hashed
 *       ranges, used at run time by wolfkmod_fips_canon_seg(). Fails if a
 *       relocation refers to a section that wolfkmod_fips_canon_seg() does
 *       not know.
 *
 * Only x86-64 relocatable ELF objects are supported.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ELF64 definitions, kept local so that the tool does not depend on the
 * build host's <elf.h>. */
#define EI_NIDENT        16
#define ELFCLASS64       2
#define ELFDATA2LSB      1
#define ET_REL           1
#define EM_X86_64        62
#define SHT_SYMTAB       2
#define SHT_RELA         4
#define SHT_NOBITS       8
#define SHT_REL          9
#define SHN_UNDEF        0
#define SHN_LORESERVE    0xff00
#define R_X86_64_64      1
#define R_X86_64_PC32    2
#define R_X86_64_PLT32   4
#define R_X86_64_32      10
#define R_X86_64_32S     11

/* Table entry layout, kinds and target sections. Keep in sync with
 * bsdkm/wolfkmod_fips.c. */
#define RELOC_OFF_MASK   0x03ffffffU
#define RELOC_SEC_SHIFT  26
#define RELOC_KIND_SHIFT 29
#define RELOC_REL32      1
#define RELOC_ABS32S     2
#define RELOC_ABS32      3
#define RELOC_ABS64      4
#define RELOC_SEC_TEXT   1
#define RELOC_SEC_RODATA 2
#define RELOC_SEC_DATA   3
#define RELOC_SEC_BSS    4
#define RELOC_SEC_KERNEL 5

typedef struct {
    unsigned char e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64Ehdr;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} Elf64Shdr;

typedef struct {
    uint32_t st_name;
    unsigned char st_info;
    unsigned char st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} Elf64Sym;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t r_addend;
} Elf64Rela;

typedef struct {
    const char *path;
    unsigned char *buf;
    size_t len;
    Elf64Ehdr eh;
    Elf64Shdr *sh;
    unsigned int symtab; /* section index of SHT_SYMTAB, 0 if none */
} ElfFile;

static void die(const char *path, const char *msg)
{
    fprintf(stderr, "fips_reloc_tool: %s: %s\n", path, msg);
    exit(1);
}

/* Return a pointer to len bytes at off, or exit if out of bounds. */
static const unsigned char *at(const ElfFile *f, uint64_t off, uint64_t len)
{
    if (off > f->len || len > f->len - off)
        die(f->path, "truncated or corrupt ELF file");
    return f->buf + off;
}

static void load_elf(const char *path, ElfFile *f)
{
    FILE *fp;
    long sz = -1;
    unsigned int i;

    memset(f, 0, sizeof(*f));
    f->path = path;
    fp = fopen(path, "rb");
    if (fp == NULL)
        die(path, "cannot open");
    if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) < 0 ||
        fseek(fp, 0, SEEK_SET) != 0)
        die(path, "cannot size");
    f->len = (size_t)sz;
    f->buf = malloc(f->len ? f->len : 1);
    if (f->buf == NULL)
        die(path, "out of memory");
    if (fread(f->buf, 1, f->len, fp) != f->len)
        die(path, "read failed");
    fclose(fp);

    memcpy(&f->eh, at(f, 0, sizeof(f->eh)), sizeof(f->eh));
    if (memcmp(f->eh.e_ident, "\177ELF", 4) != 0 ||
        f->eh.e_ident[4] != ELFCLASS64 || f->eh.e_ident[5] != ELFDATA2LSB)
        die(path, "not a little-endian ELF64 file");
    if (f->eh.e_type != ET_REL || f->eh.e_machine != EM_X86_64)
        die(path, "not an x86-64 relocatable object");
    if (f->eh.e_shentsize != sizeof(Elf64Shdr) || f->eh.e_shnum == 0 ||
        f->eh.e_shstrndx >= f->eh.e_shnum)
        die(path, "unsupported section header table");

    f->sh = calloc(f->eh.e_shnum, sizeof(Elf64Shdr));
    if (f->sh == NULL)
        die(path, "out of memory");
    memcpy(f->sh, at(f, f->eh.e_shoff,
                     (uint64_t)f->eh.e_shnum * sizeof(Elf64Shdr)),
           (size_t)f->eh.e_shnum * sizeof(Elf64Shdr));

    for (i = 0; i < f->eh.e_shnum; i++) {
        if (f->sh[i].sh_type != SHT_NOBITS)
            (void)at(f, f->sh[i].sh_offset, f->sh[i].sh_size);
        if (f->sh[i].sh_type == SHT_SYMTAB) {
            if (f->symtab != 0)
                die(path, "more than one symbol table");
            if (f->sh[i].sh_link >= f->eh.e_shnum ||
                f->sh[i].sh_entsize != sizeof(Elf64Sym))
                die(path, "bad symbol table");
            f->symtab = i;
        }
    }
}

static const char *str_at(const ElfFile *f, unsigned int strsec, uint32_t off)
{
    const Elf64Shdr *s = &f->sh[strsec];
    const char *p;

    if (off >= s->sh_size)
        die(f->path, "bad string table offset");
    p = (const char *)at(f, s->sh_offset, s->sh_size) + off;
    if (memchr(p, 0, (size_t)(s->sh_size - off)) == NULL)
        die(f->path, "unterminated string");
    return p;
}

static const char *sec_name(const ElfFile *f, unsigned int idx)
{
    return str_at(f, f->eh.e_shstrndx, f->sh[idx].sh_name);
}

static void get_sym(const ElfFile *f, uint64_t idx, Elf64Sym *sym)
{
    const Elf64Shdr *s = &f->sh[f->symtab];

    if (idx >= s->sh_size / sizeof(Elf64Sym))
        die(f->path, "bad symbol index");
    memcpy(sym, at(f, s->sh_offset + idx * sizeof(Elf64Sym), sizeof(*sym)),
           sizeof(*sym));
}

static const char *sym_name(const ElfFile *f, const Elf64Sym *sym)
{
    return str_at(f, f->sh[f->symtab].sh_link, sym->st_name);
}

/* Find a defined symbol by name. Return 1 and fill in sym if found. */
static int find_sym(const ElfFile *f, const char *name, Elf64Sym *sym)
{
    uint64_t i, n;
    int found = 0;

    if (f->symtab == 0)
        return 0;
    n = f->sh[f->symtab].sh_size / sizeof(Elf64Sym);
    for (i = 1; i < n; i++) {
        Elf64Sym s;

        get_sym(f, i, &s);
        if (s.st_shndx == SHN_UNDEF || s.st_shndx >= SHN_LORESERVE)
            continue;
        if (strcmp(sym_name(f, &s), name) != 0)
            continue;
        if (found)
            die(f->path, "duplicate definition of a FIPS marker symbol");
        *sym = s;
        found = 1;
    }
    return found;
}

static void get_rela(const ElfFile *f, unsigned int sec, uint64_t idx,
                     Elf64Rela *r)
{
    memcpy(r, at(f, f->sh[sec].sh_offset + idx * sizeof(Elf64Rela),
                 sizeof(*r)), sizeof(*r));
}

static uint64_t rela_count(const ElfFile *f, unsigned int sec)
{
    if (f->sh[sec].sh_entsize != sizeof(Elf64Rela))
        die(f->path, "bad relocation section entry size");
    return f->sh[sec].sh_size / sizeof(Elf64Rela);
}

/* Index of the section a relocation section applies to, or 0. */
static unsigned int rel_target(const ElfFile *f, unsigned int sec)
{
    if (f->sh[sec].sh_type != SHT_RELA && f->sh[sec].sh_type != SHT_REL)
        return 0;
    if (f->sh[sec].sh_info == 0 || f->sh[sec].sh_info >= f->eh.e_shnum)
        return 0;
    return f->sh[sec].sh_info;
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a & RELOC_OFF_MASK;
    uint32_t y = *(const uint32_t *)b & RELOC_OFF_MASK;

    return (x > y) - (x < y);
}

typedef struct {
    uint32_t *tab;
    size_t n;
    size_t cap;
} RelocTab;

/* Section indexes of the module sections that a relocation may refer to. */
typedef struct {
    unsigned int text;
    unsigned int ro;
    unsigned int data;
    unsigned int bss;
} ModSecs;

/* Return the RELOC_SEC_ value for the target of r, or 0 if unsupported. */
static uint32_t target_sec(const ElfFile *f, const ModSecs *ms,
                           const Elf64Rela *r)
{
    Elf64Sym sym;

    get_sym(f, r->r_info >> 32, &sym);
    if (sym.st_shndx == SHN_UNDEF) {
        /* Symbol 0 is not a kernel symbol. */
        return (r->r_info >> 32) != 0 ? RELOC_SEC_KERNEL : 0;
    }
    if (sym.st_shndx == ms->text)
        return RELOC_SEC_TEXT;
    if (sym.st_shndx == ms->ro)
        return RELOC_SEC_RODATA;
    if (sym.st_shndx == ms->data)
        return RELOC_SEC_DATA;
    if (sym.st_shndx == ms->bss)
        return RELOC_SEC_BSS;
    return 0;
}

/* Add the relocations that relocation section s applies inside the range
 * [lo, hi) of its target section to t, as offsets from lo. Return the
 * number of errors. */
static int collect(const ElfFile *f, unsigned int s, const ModSecs *ms,
                   uint64_t lo, uint64_t hi, RelocTab *t)
{
    unsigned int sec = rel_target(f, s);
    uint64_t j, cnt;
    int errors = 0;

    if (f->sh[s].sh_type != SHT_RELA)
        die(f->path, "SHT_REL relocations are not supported");
    cnt = rela_count(f, s);
    for (j = 0; j < cnt; j++) {
        Elf64Rela r;
        uint32_t type, kind, width, tsec;

        get_rela(f, s, j, &r);
        if (r.r_offset < lo || r.r_offset >= hi)
            continue;
        type = (uint32_t)(r.r_info & 0xffffffffU);
        switch (type) {
        case R_X86_64_PC32:
        case R_X86_64_PLT32:
            kind = RELOC_REL32;
            width = 4;
            break;
        case R_X86_64_32S:
            kind = RELOC_ABS32S;
            width = 4;
            break;
        case R_X86_64_32:
            kind = RELOC_ABS32;
            width = 4;
            break;
        case R_X86_64_64:
            kind = RELOC_ABS64;
            width = 8;
            break;
        default:
            fprintf(stderr, "fips_reloc_tool: %s: unsupported relocation "
                    "type %u at %s+0x%llx\n", f->path, type,
                    sec_name(f, sec), (unsigned long long)r.r_offset);
            errors++;
            continue;
        }
        if (width > hi - r.r_offset) {
            fprintf(stderr, "fips_reloc_tool: %s: relocation at %s+0x%llx "
                    "crosses the end of a FIPS range\n", f->path,
                    sec_name(f, sec), (unsigned long long)r.r_offset);
            errors++;
            continue;
        }
        tsec = target_sec(f, ms, &r);
        if (tsec == 0) {
            fprintf(stderr, "fips_reloc_tool: %s: relocation at %s+0x%llx "
                    "does not refer to .text, .rodata, .data, .bss or a "
                    "kernel symbol\n", f->path, sec_name(f, sec),
                    (unsigned long long)r.r_offset);
            errors++;
            continue;
        }
        if (t->n == t->cap) {
            t->cap = t->cap ? t->cap * 2 : 4096;
            t->tab = realloc(t->tab, t->cap * sizeof(*t->tab));
            if (t->tab == NULL)
                die(f->path, "out of memory");
        }
        t->tab[t->n++] = (uint32_t)(r.r_offset - lo) |
                         (tsec << RELOC_SEC_SHIFT) |
                         (kind << RELOC_KIND_SHIFT);
    }
    return errors;
}

static void sort_check(const ElfFile *f, RelocTab *t)
{
    size_t i;

    if (t->n > 1)
        qsort(t->tab, t->n, sizeof(*t->tab), cmp_u32);
    for (i = 1; i < t->n; i++) {
        uint32_t prev = t->tab[i - 1] & RELOC_OFF_MASK;
        uint32_t prev_width =
            (t->tab[i - 1] >> RELOC_KIND_SHIFT) == RELOC_ABS64 ? 8 : 4;

        if (prev + prev_width > (t->tab[i] & RELOC_OFF_MASK))
            die(f->path, "overlapping relocations in a FIPS range");
    }
}

static void print_tab(const char *name, uint64_t range_len, const RelocTab *t)
{
    size_t i;

    printf("const unsigned int wolfkmod_fips_reloc_%s_len = 0x%llxU;\n"
           "const unsigned int wolfkmod_fips_reloc_%s_tab_len = %luU;\n"
           "const unsigned int wolfkmod_fips_reloc_%s_tab[] = {",
           name, (unsigned long long)range_len, name, (unsigned long)t->n,
           name);
    for (i = 0; i < t->n; i++)
        printf("%s0x%08xU,", (i % 6) ? " " : "\n    ", t->tab[i]);
    printf("\n    0xffffffffU\n};\n");
}

static int cmd_table(const char *path)
{
    ElfFile f;
    Elf64Sym first, last, ro_start, ro_end, data, bss;
    ModSecs ms;
    unsigned int s;
    RelocTab text = { NULL, 0, 0 };
    RelocTab ro = { NULL, 0, 0 };
    int errors = 0;

    load_elf(path, &f);
    if (!find_sym(&f, "wolfCrypt_FIPS_first", &first) ||
        !find_sym(&f, "wolfCrypt_FIPS_last", &last) ||
        !find_sym(&f, "wolfCrypt_FIPS_ro_start", &ro_start) ||
        !find_sym(&f, "wolfCrypt_FIPS_ro_end", &ro_end))
        die(path, "FIPS fencepost symbols not found");
    if (!find_sym(&f, "wolfkmod_fips_data_anchor", &data) ||
        !find_sym(&f, "wolfkmod_fips_bss_anchor", &bss))
        die(path, "wolfkmod_fips_data_anchor/bss_anchor not found");
    if (first.st_shndx != last.st_shndx || first.st_value >= last.st_value)
        die(path, "wolfCrypt_FIPS_first/last not in order in one section");
    if (ro_start.st_shndx != ro_end.st_shndx ||
        ro_start.st_value >= ro_end.st_value)
        die(path, "wolfCrypt_FIPS_ro_start/end not in order in one section");
    if (last.st_value - first.st_value > RELOC_OFF_MASK ||
        ro_end.st_value - ro_start.st_value > RELOC_OFF_MASK)
        die(path, "FIPS range too large");
    ms.text = first.st_shndx;
    ms.ro = ro_start.st_shndx;
    ms.data = data.st_shndx;
    ms.bss = bss.st_shndx;
    if (ms.text == ms.ro)
        die(path, "FIPS code and read-only ranges in one section");
    if (ms.data == ms.text || ms.data == ms.ro || ms.bss == ms.text ||
        ms.bss == ms.ro || ms.bss == ms.data)
        die(path, "data or bss anchor in an unexpected section");

    for (s = 1; s < f.eh.e_shnum; s++) {
        unsigned int t = rel_target(&f, s);

        if (t == ms.text)
            errors += collect(&f, s, &ms, first.st_value, last.st_value,
                              &text);
        else if (t == ms.ro)
            errors += collect(&f, s, &ms, ro_start.st_value, ro_end.st_value,
                              &ro);
    }
    if (errors > 0) {
        fprintf(stderr, "fips_reloc_tool: %s: %d relocation error(s)\n",
                path, errors);
        return 1;
    }
    sort_check(&f, &text);
    sort_check(&f, &ro);

    printf("/* Generated by fips_reloc_tool: do not edit.\n"
           " *\n"
           " * Relocations that the kernel linker applies inside the FIPS\n"
           " * code range (wolfCrypt_FIPS_first..wolfCrypt_FIPS_last) and\n"
           " * read-only range (wolfCrypt_FIPS_ro_start..wolfCrypt_FIPS_ro_end).\n"
           " * Each entry is the offset from the start of its range (bits\n"
           " * 0-25), the section it refers to (bits 26-28) and the kind\n"
           " * (bits 29-31). See bsdkm/wolfkmod_fips.c.\n"
           " */\n\n"
           "extern const unsigned int wolfkmod_fips_reloc_text_len;\n"
           "extern const unsigned int wolfkmod_fips_reloc_text_tab_len;\n"
           "extern const unsigned int wolfkmod_fips_reloc_text_tab[];\n"
           "extern const unsigned int wolfkmod_fips_reloc_ro_len;\n"
           "extern const unsigned int wolfkmod_fips_reloc_ro_tab_len;\n"
           "extern const unsigned int wolfkmod_fips_reloc_ro_tab[];\n\n");
    print_tab("text", last.st_value - first.st_value, &text);
    printf("\n");
    print_tab("ro", ro_end.st_value - ro_start.st_value, &ro);

    free(text.tab);
    free(ro.tab);
    free(f.sh);
    free(f.buf);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "table") == 0)
        return cmd_table(argv[2]);
    fprintf(stderr, "usage: fips_reloc_tool table module.ko\n");
    return 2;
}
