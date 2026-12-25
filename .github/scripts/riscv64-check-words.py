#!/usr/bin/env python3
"""Check hand-encoded RISC-V '.word' instructions against their comments.

The RISC-V asm in wolfcrypt/src/port/riscv64 emits vector and vector-crypto
instructions as '.word 0x...' (so older assemblers can build it), each after
a comment giving the mnemonic.  This assembles every commented mnemonic with
the cross assembler and checks it encodes to the '.word' that follows, in
both the .S ('# mnem' / '.word') and inline-asm _c.c ('/* mnem */' /
'".word 0x..."') forms.

Usage: riscv64-check-words.py [--as AS] [--objcopy OBJCOPY] FILE...
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

MARCH = "rv64gcv_zbb_zbkb_zvbb_zvbc_zvkg_zvkned_zvknhb"

COMMENT_RE = [
    re.compile(r"^\s*#\s+(v\S+\s.*?|csrr\s.*?)\s*$"),
    re.compile(r"^\s*/\*\s+(v\S+\s.*?|csrr\s.*?)\s*\*/\s*$"),
]
WORD_RE = [
    re.compile(r"^\s*\.word\s+(0x[0-9a-fA-F]+)\s*$"),
    re.compile(r'^\s*"\.word\s+(0x[0-9a-fA-F]+)\\n\\t"\s*$'),
]


def pairs(path):
    """Yield (line number, mnemonic, word) for each comment + .word pair."""
    with open(path) as f:
        lines = f.read().split("\n")
    for i in range(len(lines) - 1):
        for c_re, w_re in zip(COMMENT_RE, WORD_RE):
            c = c_re.match(lines[i])
            if not c:
                continue
            w = w_re.match(lines[i + 1])
            if w:
                yield i + 2, c.group(1), int(w.group(1), 16)
            break


def assemble(asm, objcopy, mnems, tmp):
    src = os.path.join(tmp, "w.s")
    obj = os.path.join(tmp, "w.o")
    binf = os.path.join(tmp, "w.bin")
    with open(src, "w") as f:
        f.write("\t.option norvc\n\t.text\n")
        for m in mnems:
            f.write("\t%s\n" % m)
    subprocess.run([asm, "-march=" + MARCH, "-o", obj, src], check=True)
    subprocess.run([objcopy, "-O", "binary", "--only-section=.text", obj,
                    binf], check=True)
    with open(binf, "rb") as f:
        data = f.read()
    if len(data) != 4 * len(mnems):
        sys.exit("unexpected .text size %d for %d instructions"
                 % (len(data), len(mnems)))
    return [int.from_bytes(data[i:i + 4], "little")
            for i in range(0, len(data), 4)]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--as", dest="asm", default="riscv64-linux-gnu-as")
    ap.add_argument("--objcopy", default="riscv64-linux-gnu-objcopy")
    ap.add_argument("files", nargs="+")
    args = ap.parse_args()

    found = [(path,) + p for path in args.files for p in pairs(path)]
    if not found:
        sys.exit("no commented .word instructions found")
    uniq = sorted(set(m for _, _, m, _ in found))
    with tempfile.TemporaryDirectory() as tmp:
        enc = dict(zip(uniq, assemble(args.asm, args.objcopy, uniq, tmp)))

    bad = 0
    for path, line, mnem, word in found:
        if enc[mnem] != word:
            bad += 1
            print("%s:%d: '%s' assembles to 0x%08x, .word is 0x%08x"
                  % (path, line, mnem, enc[mnem], word))
    print("%d .word instruction(s) checked (%d distinct), %d mismatch(es)"
          % (len(found), len(uniq), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
