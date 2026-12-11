#!/usr/bin/env python3
# Keeps wolfssl/wolfcrypt/build_check_list.h in step with the public headers.
#
# wc_CheckBuildConfig() compares an application's fingerprint of the build
# configuration with the loaded library's: feature-macro bits and the sizes
# of public structs, both listed in build_check_list.h. The list is
# maintained by hand, so the risk is a new macro that changes a public
# struct's layout without anyone adding it there. A mismatch on that macro
# would then pass the check and corrupt memory at run time, which is exactly
# what the check exists to prevent.
#
# Rule enforced for every struct or union defined in the public headers
# (wolfssl/*.h, wolfssl/wolfcrypt/*.h, wolfssl/openssl/*.h; internal.h and
# port/ excluded) that has #if-guarded members, i.e. whose layout depends on
# the configuration. It must be one of:
#   * sized: a size slot (WC_BCS) in build_check_list.h records it;
#   * covered: embedded by value, directly or transitively, in a sized
#     struct, so that struct's size changes with it;
#   * fingerprinted: every macro guarding its members is a feature bit
#     (WC_BCF) in build_check_list.h;
#   * allowlisted in UNCHECKED below, with the reason it does not matter
#     to applications.
#
# Size is not enough for a member that can fit into existing padding: on
# LP64 an int before an 8-byte-aligned member, or at the end of a struct,
# can appear or vanish without changing sizeof() while moving every member
# after it. So in every struct that is not allowlisted, sized or covered
# included, a conditional block whose members are all bitfields or single
# members of a type narrower than 8 bytes (SMALL_TYPES, plus typedefs and
# enums of those) must have every guarding macro fingerprinted. A block
# with a pointer, array, 64-bit or struct member always changes the size.
#
# Also checked:
#   * every header that defines or undefines a fingerprinted macro is
#     reachable through build_check.h's includes, so the library and an
#     application see the same value whatever else they include; or the
#     macro is in DERIVED below, meaning its list entry repeats the header's
#     derivation;
#   * every macro named in build_check_list.h appears somewhere in the
#     source tree's headers or build system (catches typos and renames);
#   * every size-slot type is defined in a public header;
#   * every allowlist entry still names a struct that exists.
#
# Findings are emitted as GitHub workflow commands (::error) so they surface
# as annotations, and as plain text so the log reads locally.
#
# Usage: check-build-config-list.py [--root DIR] [--verbose]

import argparse
import pathlib
import re
import sys

# The two checks, each with its own list. A struct is checked against the
# list of the layer its header belongs to: wolfssl/wolfcrypt/ headers against
# the wolfCrypt list, wolfssl/ and wolfssl/openssl/ headers against the TLS
# list. gate holds the macros a build_check.h body is wrapped in.
LAYERS = (
    {'name': 'wolfCrypt',
     'list': 'wolfssl/wolfcrypt/build_check_list.h',
     'header': 'wolfssl/wolfcrypt/build_check.h',
     'gate': {'WC_BUILD_CONFIG_CHECK'},
     'scope': lambda rel: rel.startswith('wolfssl/wolfcrypt/')},
    {'name': 'TLS',
     'list': 'wolfssl/build_check_list.h',
     'header': 'wolfssl/build_check.h',
     'gate': {'WOLFSSL_BUILD_CONFIG_CHECK', 'WOLFCRYPT_ONLY'},
     'scope': lambda rel: not rel.startswith('wolfssl/wolfcrypt/')},
)

# Headers outside wolfssl/wolfcrypt/ that the wolfCrypt check may reach: it
# must not depend on the TLS layer.
WOLFCRYPT_MAY_REACH = {'wolfssl/options.h', 'wolfssl/version.h'}

# Structs with configuration-dependent layouts that applications do not
# allocate or access, so they need no fingerprint. Keep reasons short;
# "internal" means only reached through pointers the library hands out, or
# only used inside the library.
UNCHECKED = {
    # Debug, test and tracking scaffolding.
    'func_args': 'test.h harness, built with the library flags',
    'tcp_ready': 'test.h harness, built with the library flags',
    'memHint': 'memory tracking debug build only',
    'memoryStats': 'memory tracking debug build only',
    'stack_size_debug_context': 'stack size debug build only',
    'wc_rng_debug_stats_snapshot': 'RNG debug statistics',
    'w64wrapper': 'internal 64-bit arithmetic helper',
    # Platform plumbing, filled and read only inside the library.
    'gnrc_wolfssl_ctx': 'RIOT-OS I/O glue, internal',
    'socket_connector': 'RIOT-OS I/O glue, internal',
    'WC_ASYNC_DEV': 'async device, internal',
    'WC_ASYNC_SW': 'async software device, internal',
    'wc_rng_bank_inst': 'RNG bank instance, internal',
    'WOLFSSL_HEAP': 'static memory heap, used through API only',
    'WOLFSSL_HEAP_HINT': 'static memory heap hint, used through API only',
    # Library-internal state reached through opaque handles.
    'SessionRow': 'session cache, internal',
    'ClientRow': 'client session cache, internal',
    'SignatureCtx': 'certificate signature verify state, internal',
    'CertStatus': 'OCSP response parsing, internal',
    'Signer': 'CA table entry, internal',
    'DecodedCRL': 'CRL parsing, internal',
    'wc_LmsParamsMap': 'constant parameter table, internal',
    'LmsParams': 'constant parameter table, reached by const pointer',
    'LmsState': 'LMS signing work state, internal',
    'XmssState': 'XMSS signing work state, internal',
    'sp_int_minimal': 'SP math temporary, internal',
    'WOLFSSL_CRYPTO_EX_DATA': 'ex_data storage, accessed through API only',
    'WOLFSSL_X509_STORE': 'opaque, created by wolfSSL_X509_STORE_new()',
    'WOLFSSL_BIO_ADDR': 'BIO address union, accessed through API only',
    'DerBuffer': 'allocated by wc_AllocDer() only; the conditional ref is '
                 'the last member, so the fields applications read stay put',
}

# Size-slot types that are scalars or arrays rather than structs.
SCALAR_SLOTS = {'void*', 'long', 'size_t', 'mp_digit'}

# Fingerprinted macros that a header build_check.h does not always include
# defines or undefines itself. The list entry makes the bit independent of
# whether the header was included: it repeats the header's derivation (or,
# for ssl.h's NO_TLS changes, reads a marker the header leaves), or records
# the bit only in configurations where build_check.h includes the header.
DERIVED = {
    ('wolfssl/internal.h', 'WOLFSSL_TICKET_HAVE_ID'):
        'defined with WOLFSSL_EARLY_DATA and HAVE_SESSION_TICKET',
    ('wolfssl/wolfcrypt/sp.h', 'WOLFSSL_HAVE_SP_ECC'):
        'undefined without HAVE_ECC',
    ('wolfssl/wolfcrypt/sp_int.h', 'WOLFSSL_SP_INT_NEGATIVE'):
        'defined with OPENSSL_EXTRA and ASN; sp_int.h is SP math only',
    ('wolfssl/wolfcrypt/aes.h', 'WOLFSSL_ARM32_AES_HW_FLAGS'):
        'defined for 32-bit ARM assembly, outside the NO_AES guard',
    ('wolfssl/wolfcrypt/hmac.h', 'WC_HMAC_HAVE_KEY_LOCATION'):
        'defined with WOLF_CRYPTO_CB and WOLF_CRYPTO_CB_SETKEY, unless '
        'WOLFSSL_NO_HMAC_KEY_LOCATION',
    ('wolfssl/wolfcrypt/dilithium.h', 'WOLFSSL_MLDSA_DYNAMIC_KEYS'):
        'legacy WOLFSSL_DILITHIUM_DYNAMIC_KEYS alias',
    ('wolfssl/wolfcrypt/dilithium.h', 'WOLFSSL_MLDSA_ASSIGN_KEY'):
        'legacy WOLFSSL_DILITHIUM_ASSIGN_KEY alias',
    ('wolfssl/wolfcrypt/dilithium.h', 'WC_MLDSA_CACHE_PRIV_VECTORS'):
        'legacy WC_DILITHIUM_CACHE_PRIV_VECTORS alias',
    ('wolfssl/wolfcrypt/dilithium.h', 'WC_MLDSA_CACHE_PUB_VECTORS'):
        'legacy WC_DILITHIUM_CACHE_PUB_VECTORS alias',
    ('wolfssl/wolfcrypt/port/maxim/max3266x.h', 'WOLFSSL_HASH_KEEP'):
        'defined with WOLFSSL_MAX3266X_SHA_ONESHOT on MAX3266x',
}

# Identifiers in #if expressions that are not configuration macros: the
# defined operator, compiler and platform predefines, include guards and
# *_TYPE_DEFINED guards (but not HAVE_*_H, which are configuration),
# export macros, version tests, and the numeric
# math-size values (their effect on layout is caught by the mp_int and key
# size slots). Keep this narrow: an identifier excluded here is never
# checked, so a real feature flag that matched (ALT_ECC_SIZE, for one, would
# match a "*_SIZE" pattern) could slip through.
# (header, value macro): headers that give a recorded value another
# definition but are included in exactly the configurations where
# build_check.h includes them, so both sides see the same one.
VALUE_HOMES = {
    ('wolfssl/wolfcrypt/tfm.h', 'FP_MAX_BITS'):
        'wolfmath.h includes it for USE_FAST_MATH, the only backend using it',
    ('wolfssl/wolfcrypt/sp_int.h', 'SP_INT_BITS'):
        'wolfmath.h includes it for SP math, the only backend using it',
    ('wolfssl/wolfcrypt/sp_int.h', 'SP_WORD_SIZE'):
        'wolfmath.h includes it for SP math, the only backend using it',
}

NOT_CONFIG = re.compile(
    r'^(defined|__\w+|_MSC_VER|_WIN32|_WIN64|WIN32|_M_X64|_M_IX86|'
    r'WOLF_C89|WOLF_C99|HAVE_ANONYMOUS_INLINE_AGGREGATES|'
    r'\w+_TYPE_DEFINED|(?!HAVE_)\w+_H_?|WOLFSSL_API|WOLFSSL_LOCAL|'
    r'FIPS_VERSION\w*|HAVE_FIPS_VERSION\w*|SELF_TEST_VERSION\w*|'
    r'LIBWOLFSSL_VERSION_HEX|SP_WORD_SIZE|SP_INT_BITS|SP_INT_DIGITS|'
    r'FP_MAX_BITS|[A-Z]{1,2})$')


def error(msg, path=None):
    loc = 'file=%s::' % path if path else '::'
    print('::error %s%s' % (loc, msg))


def public_headers(root):
    out = []
    for sub in ('wolfssl', 'wolfssl/wolfcrypt', 'wolfssl/openssl'):
        for p in sorted((root / sub).glob('*.h')):
            if p.name in ('internal.h', 'options.h', 'build_check_list.h',
                          'build_check_common.h'):
                continue
            out.append(p)
    return out


def strip_comments(text):
    text = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'),
                  text, flags=re.S)
    return re.sub(r'//[^\n]*', '', text)


def cond_stacks(text):
    """For each line of text, the preprocessor conditions it is under: a
    tuple of branches, each the tuple of #if/#elif lines that open it plus
    '#else' if it is a later branch. Two lines in different branches of one
    conditional get stacks that differ in that entry."""
    stacks = []
    stack = []
    for line in text.split('\n'):
        d = re.match(r'\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b', line)
        if d:
            kw = d.group(1)
            if kw in ('if', 'ifdef', 'ifndef'):
                stack.append((line.strip(),))
            elif stack and kw == 'elif':
                stack[-1] = stack[-1] + (line.strip(),)
            elif stack and kw == 'else':
                stack[-1] = stack[-1] + ('#else',)
            elif stack:
                stack.pop()
        stacks.append(tuple(stack))
    return stacks


def distinguishing_macros(stacks):
    """The configuration macros in the conditions that select between
    several definitions of one name: those not shared by all of them."""
    common = set(stacks[0])
    for st in stacks[1:]:
        common &= set(st)
    lines = [l for st in stacks for br in st if br not in common
             for l in br if l != '#else']
    return guard_macros(lines)


def preprocessed_text(path):
    # Splice continued lines first, so that a condition continued onto the
    # next line is parsed whole.
    return strip_comments(re.sub(r'\\\n', '', path.read_text(errors='replace')))


def decl_shape(decl):
    """'array', 'pointer' or 'scalar': how a declaration stores its value.
    A pointer and an inline array can take the same room in a struct, so
    switching between them can leave sizeof() unchanged."""
    if '[' in decl:
        return 'array'
    if '*' in decl:
        return 'pointer'
    return 'scalar'


def member_shapes(body):
    """{member name: shape} for the top-level members of a struct body."""
    flat = body
    while True:
        nested = re.sub(r'\{[^{}]*\}', ' ', flat)
        if nested == flat:
            break
        flat = nested
    flat = '\n'.join(l for l in flat.split('\n')
                     if not re.match(r'\s*#', l))
    out = {}
    for decl in flat.split(';'):
        decl = decl.strip()
        if not decl or '(' in decl:
            continue
        m = re.search(r'(\w+)\s*(?:\[[^\]]*\]\s*)*$', decl)
        if m:
            out[m.group(1)] = decl_shape(decl)
    return out


def find_typedefs(path):
    """Yield (name, shape, stack) for each typedef of a non-struct type,
    such as "typedef char name_t[12];" or "typedef const char* name_t;"."""
    text = preprocessed_text(path)
    stacks = cond_stacks(text)
    for m in re.finditer(r'\btypedef\s+(?!struct\b|union\b|enum\b)'
                         r'[^;{}()]*?\b(\w+)\s*(?:\[[^\]]*\]\s*)*;', text):
        yield (m.group(1), decl_shape(m.group(0)),
               stacks[text.count('\n', 0, m.start())])


def find_structs(path):
    """Yield (names, body, guard_lines, stack) for each struct/union
    definition.

    names holds the tag and any typedef name. body is the full text between
    the braces (nested definitions included). guard_lines are the
    preprocessor conditionals inside the body. stack is the conditions the
    definition is under (see cond_stacks()).
    """
    text = preprocessed_text(path)
    stacks = cond_stacks(text)
    head = re.compile(r'(typedef\s+)?\b(struct|union)\s+(\w*)\s*\{')
    pos = 0
    while True:
        m = head.search(text, pos)
        if not m:
            return
        depth = 0
        i = m.end() - 1
        while i < len(text):
            if text[i] == '{':
                depth += 1
            elif text[i] == '}':
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = text[m.end():i]
        names = set()
        if m.group(3):
            names.add(m.group(3))
        if m.group(1):
            tm = re.match(r'\s*(\w+)', text[i + 1:])
            if tm:
                names.add(tm.group(1))
        guards = [l for l in body.split('\n')
                  if re.match(r'\s*#\s*(if|ifdef|ifndef|elif)\b', l)]
        yield names, body, guards, stacks[text.count('\n', 0, m.start())]
        # Continue inside the body too, so nested named structs are seen.
        pos = m.end()


def guard_macros(lines):
    macs = set()
    for l in lines:
        expr = re.sub(r'^\s*#\s*\w+', '', l)
        for ident in re.findall(r'\b[A-Za-z_]\w*\b', expr):
            if ident.upper() != ident or NOT_CONFIG.match(ident):
                continue
            macs.add(ident)
    return macs


# Types narrower than 8 bytes on every supported platform. A member of one
# of these can fit into the padding before an 8-byte-aligned member or at
# the end of the struct, leaving sizeof() unchanged while moving the members
# that follow. Extended at run time with typedefs and enums of these found
# in the public headers (see small_typedefs()).
SMALL_TYPES = {
    'byte', 'char', 'word8', 'word16', 'word32', 'sword8', 'sword16',
    'sword32', 'short', 'int', 'bool', 'enum', 'int8_t', 'uint8_t',
    'int16_t', 'uint16_t', 'int32_t', 'uint32_t', 'WC_BITFIELD',
    'WC_ATOMIC_UINT_ARG', 'WC_ATOMIC_INT_ARG', 'wolfSSL_Atomic_Int',
    'wolfSSL_Atomic_Uint', 'pid_t',
}


def small_typedefs(root):
    """Names typedef'd in the public headers to a small type or an enum."""
    out = set()
    for p in public_headers(root):
        text = strip_comments(re.sub(r'\\\n', '', p.read_text(errors='replace')))
        for name in re.findall(r'typedef\s+enum\b[^;{]*\{[^}]*\}\s*(\w+)\s*;',
                               text):
            out.add(name)
        for name in re.findall(r'typedef\s+enum\s+\w+\s+(\w+)\s*;', text):
            out.add(name)
        for base, name in re.findall(
                r'typedef\s+(?:(?:const|volatile|unsigned|signed)\s+)*'
                r'(\w+)\s+(\w+)\s*;', text):
            out.add((base, name))
    small = set(SMALL_TYPES) | {n for n in out if isinstance(n, str)}
    pairs = [n for n in out if not isinstance(n, str)]
    grew = True
    while grew:
        grew = False
        for base, name in pairs:
            if base in small and name not in small:
                small.add(name)
                grew = True
    return small


def member_is_small(s, small):
    """True if the member declaration s can fit into padding: a bitfield,
    a pointer (function pointers included), or a single (not array) member
    of a small type. A struct can be aligned to 16 bytes or more (ALIGN16,
    WOLFSSL_USE_ALIGN), so its padding can hold even an 8-byte pointer."""
    if re.search(r':\s*\d+\s*;$', s):
        return True
    if '[' in s or s.startswith('}'):
        return False
    if '*' in s:
        return True
    if '(' in s:
        return False
    words = re.findall(r'\w+', s)
    for w in words:
        if w in ('const', 'volatile', 'unsigned', 'signed', 'struct',
                 'union') or re.match(r'ALIGN\d+$', w):
            continue
        return w in small
    return False


SMALL = None


def subword_macros(body):
    """Macros guarding a conditional block whose members are all small.

    Each #if/#elif/#else branch is a block of its own and is charged to the
    macros of its #if chain. A nested block's members are members of the
    enclosing block too, so an outer condition is only charged when
    everything under it is small.
    """
    out = set()
    stack = []

    def close(b):
        if b['sub'] and not b['big']:
            out.update(b['macs'])
        b['chain_sub'] |= b['sub']
        b['chain_big'] |= b['big']

    def member(kind):
        if stack:
            stack[-1][kind] = True

    for line in body.split('\n'):
        s = line.strip()
        if re.match(r'#\s*(if|ifdef|ifndef)\b', s):
            stack.append({'macs': guard_macros([s]), 'sub': False,
                          'big': False, 'chain_sub': False,
                          'chain_big': False})
        elif re.match(r'#\s*(elif|else)\b', s) and stack:
            b = stack[-1]
            close(b)
            b.update(macs=b['macs'] | guard_macros([s]), sub=False,
                     big=False)
        elif re.match(r'#\s*endif\b', s) and stack:
            b = stack.pop()
            close(b)
            if b['chain_sub']:
                member('sub')
            if b['chain_big']:
                member('big')
        elif s.endswith(';') and not s.startswith('#'):
            member('sub' if member_is_small(s, SMALL) else 'big')
    return out


def reachable_headers(root, start, gate):
    """Headers that start always includes, directly or transitively.

    An #include counts only when no configuration macro guards it (include
    guards and the other NOT_CONFIG names do not count): a header that
    build_check.h reaches only in some configurations, such as sp_int.h,
    which wolfmath.h includes for SP math only, is not seen by the library
    in the others, while an application may include it directly.
    """
    seen = set()
    work = [start]
    inc = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')
    while work:
        rel = work.pop()
        if rel in seen:
            continue
        p = root / rel
        if not p.is_file():
            continue
        seen.add(rel)
        text = strip_comments(re.sub(r'\\\n', '', p.read_text(errors='replace')))
        stack = []
        for line in text.split('\n'):
            s = line.strip()
            if re.match(r'#\s*(if|ifdef|ifndef)\b', s):
                # A build_check.h body is under its layer's gate macros;
                # without them there is nothing to compare.
                stack.append(bool(guard_macros([s]) - gate))
            elif re.match(r'#\s*elif\b', s) and stack:
                stack[-1] = True
            elif re.match(r'#\s*else\b', s) and stack:
                # The #else of a plain include guard is never taken; any
                # other #else is a configuration branch.
                stack[-1] = True
            elif re.match(r'#\s*endif\b', s) and stack:
                stack.pop()
            else:
                m = inc.match(s)
                # settings.h is the platform switchboard every wolfSSL
                # header starts with; the port settings headers it pulls in
                # are not included on their own, so its conditions are the
                # same on both sides.
                if not m or (any(stack) and
                             not rel.endswith('wolfcrypt/settings.h')):
                    continue
                name = m.group(1)
                for cand in (name,
                             str(pathlib.PurePosixPath(rel).parent / name)):
                    if cand.startswith('wolfssl/') and \
                            (root / cand).is_file():
                        work.append(cand)
                        break
    return seen


def norm_cond(line):
    """A preprocessor condition line as a comparable expression."""
    s = line.strip()
    m = re.match(r'#\s*ifdef\s+(\w+)', s)
    if m:
        return 'defined(%s)' % m.group(1)
    m = re.match(r'#\s*ifndef\s+(\w+)', s)
    if m:
        return '!defined(%s)' % m.group(1)
    s = re.sub(r'^#\s*if\s*', '', s)
    s = re.sub(r'defined\s+(\w+)', r'defined(\1)', s)
    s = re.sub(r'\s+', '', s)
    while s.startswith('(') and s.endswith(')') and \
            s.count('(') == s.count(')'):
        s = s[1:-1]
    return s


def include_conds(path):
    """{included header: [conditions]} for path's direct includes."""
    text = strip_comments(re.sub(r'\\\n', '', path.read_text(errors='replace')))
    stack = []
    out = {}
    for line in text.split('\n'):
        s = line.strip()
        if re.match(r'#\s*(if|ifdef|ifndef)\b', s):
            stack.append(s)
        elif re.match(r'#\s*(elif|else)\b', s) and stack:
            stack[-1] = None
        elif re.match(r'#\s*endif\b', s) and stack:
            stack.pop()
        else:
            m = re.match(r'#\s*include\s*<(wolfssl/[^>]+)>', s)
            if m:
                out[m.group(1)] = [x for x in stack]
    return out


def define_conds(path, mac):
    """For each #define/#undef of mac in path, the enclosing conditions."""
    text = strip_comments(re.sub(r'\\\n', '', path.read_text(errors='replace')))
    stack = []
    out = []
    for line in text.split('\n'):
        s = line.strip()
        if re.match(r'#\s*(if|ifdef|ifndef)\b', s):
            stack.append(s)
        elif re.match(r'#\s*(elif|else)\b', s) and stack:
            stack[-1] = None
        elif re.match(r'#\s*endif\b', s) and stack:
            stack.pop()
        elif re.match(r'#\s*(define|undef)\s+%s\b' % mac, s):
            out.append([norm_cond(x) for x in stack if x is not None])
    return out


def guarded_like_include(root, rel, mac, inc, gate):
    """True if every change of mac in header rel is under the same
    condition that build_check.h includes rel under, so it happens exactly
    when build_check.h sees it."""
    if rel not in inc:
        return False
    need = inc[rel]
    if not need or any(c is None for c in need):
        return False
    # Drop build_check.h's include guard and its layer's gate wrapper.
    need = [norm_cond(c) for c in need
            if guard_macros([c]) - gate]
    sites = define_conds(root / rel, mac)
    return bool(need) and bool(sites) and \
        all(all(c in site for c in need) for site in sites)


def overridable_macros(root):
    """Macros a header defines only when they are not defined yet, so that
    an application or user_settings.h can override them, and the
    replacement text of every object-like macro.

    returns (overridable: macro -> set of headers, defs: macro -> list of
    replacement texts).
    """
    overridable = {}
    defs = {}
    for p in root.glob('wolfssl/**/*.h'):
        rel = p.relative_to(root).as_posix()
        text = strip_comments(re.sub(r'\\\n', '', p.read_text(errors='replace')))
        here = set()
        for m in re.finditer(r'^\s*#\s*define\s+(\w+)(?!\()[ \t]*(.*)$', text,
                             re.M):
            defs.setdefault(m.group(1), []).append(m.group(2))
            here.add(m.group(1))
        # Enum constants are aliases too (CTC_MAX_ALT_SIZE =
        # WC_CTC_MAX_ALT_SIZE): follow their initializers like macros.
        for body in re.findall(r'\benum\b[^{;]*\{([^}]*)\}', text):
            body = '\n'.join(l for l in body.split('\n')
                             if not re.match(r'\s*#', l))
            for m in re.finditer(r'(\w+)\s*=\s*([^,]+)', body):
                defs.setdefault(m.group(1), []).append(m.group(2).strip())
        for m in re.finditer(
                r'#\s*(?:ifndef\s+(\w+)|if\s+!\s*defined\s*\(?\s*(\w+))', text):
            mac = m.group(1) or m.group(2)
            if mac in here:
                overridable.setdefault(mac, set()).add(rel)
    return overridable, defs


def capacity_macros(expr, overridable, defs, seen=None):
    """The overridable macros that an array length expression depends on,
    following macro definitions until the first overridable one: its value
    then fixes the length."""
    if seen is None:
        seen = set()
    found = set()
    for ident in re.findall(r'\b[A-Za-z_]\w*\b', expr):
        if ident in seen:
            continue
        seen.add(ident)
        if ident in overridable:
            found.add(ident)
            continue
        for rep in defs.get(ident, []):
            found |= capacity_macros(rep, overridable, defs, seen)
    return found


def all_includes(root, start):
    """Every header start includes, directly or transitively, under any
    condition."""
    seen = set()
    work = [start]
    inc = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)
    while work:
        rel = work.pop()
        if rel in seen or not (root / rel).is_file():
            continue
        seen.add(rel)
        for name in inc.findall((root / rel).read_text(errors='replace')):
            for cand in (name, str(pathlib.PurePosixPath(rel).parent / name)):
                if cand.startswith('wolfssl/') and (root / cand).is_file():
                    work.append(cand)
                    break
    return seen


def check_layer(root, layer, structs, by_name, found, capacity, alt_types):
    """Check one layer's list. Returns (errors, summary line)."""
    errors = 0
    listname = layer['list']
    listing = (root / listname).read_text()
    features = set(re.findall(
        r'WC_BCF(?:_NO)?\(\s*\d+\s*,\s*\d+\s*,\s*(\w+)\s*\)', listing))
    values = set(re.findall(
        r'WC_BCV(?:_UNKNOWN)?\(\s*\d+\s*,\s*(\w+)\s*\)', listing))
    overridable, defs = capacity
    sized = set()
    for t in re.findall(r'WC_BCS(?:_NO|_UNKNOWN)?\(\s*\d+\s*,\s*([^)]+?)\s*\)',
                        listing):
        sized.add(t.replace('struct ', '').strip())

    # Coverage: sized structs, plus anything embedded by value in one.
    covered = set()
    work = [rec for n in sized for rec in by_name.get(n, [])]
    missing_sized = sorted(n for n in sized if n not in by_name and
                           n not in SCALAR_SLOTS)
    while work:
        rec = work.pop()
        if id(rec) in covered:
            continue
        covered.add(id(rec))
        # "Type name;" or "Type name[..];" or "struct Tag name;" - not
        # pointers.
        for t in re.findall(
                r'(?:^|[;{}\n])\s*(?:ALIGN\d+\s+)?(?:const\s+)?'
                r'(?:(?:struct|union)\s+)?'
                r'(\w+)\s+(?:ALIGN\d+\s+)?\w+\s*(?:\[[^\]]*\]\s*)*;',
                rec['body']):
            for sub in by_name.get(t, []):
                if id(sub) not in covered:
                    work.append(sub)

    checked = 0
    in_scope = 0
    for rec in structs:
        if not layer['scope'](rec['path'].as_posix()):
            continue
        if rec['names'] & set(UNCHECKED):
            continue
        name = '/'.join(sorted(rec['names']))
        # Several definitions of the struct in one header, chosen by the
        # preprocessor, where one keeps a member inline that another points
        # to: the layouts can differ without the sizes differing, so the
        # macros choosing need bits.
        alts = [r for n in rec['names'] for r in by_name.get(n, [])
                if r['path'] == rec['path']]
        alts = list({id(r): r for r in alts}.values())
        if len(alts) > 1 and rec is alts[0]:
            shapes = {}
            for r in alts:
                for mem, shape in member_shapes(r['body']).items():
                    shapes.setdefault(mem, set()).add(shape)
            moved = sorted(m for m, sh in shapes.items() if len(sh) > 1)
            unlisted = sorted(distinguishing_macros(
                [r['stack'] for r in alts]) - features) if moved else []
            if unlisted:
                error('build-config check: public struct %s has %d '
                      'definitions, chosen by %s, that store %s differently '
                      '(inline or through a pointer). Add feature bits '
                      '(WC_BCF) for %s to %s, or allowlist the struct in '
                      'UNCHECKED in %s.' %
                      (name, len(alts), ', '.join(unlisted), ', '.join(moved),
                       'it' if len(unlisted) == 1 else 'them', listname,
                       pathlib.Path(__file__).name), rec['path'])
                errors += 1
        # A member whose type is typedef'd differently under different
        # conditions.
        for t in sorted(set(re.findall(r'\b(\w+)\s+\**\s*\w+\s*(?:\[[^\]]*\]\s*)*;',
                                       rec['body']))):
            if t not in alt_types:
                continue
            tpath, macs = alt_types[t]
            unlisted = sorted(macs - features)
            if unlisted:
                error('build-config check: public struct %s has a member of '
                      'type %s, which %s defines as a pointer or inline '
                      'depending on %s. Add feature bits (WC_BCF) for %s to '
                      '%s.' %
                      (name, t, tpath, ', '.join(unlisted),
                       'it' if len(unlisted) == 1 else 'them', listname),
                      rec['path'])
                errors += 1
        # An overridable array length can change within the struct's
        # padding, moving later members without changing its size.
        caps = set()
        for dim in re.findall(r'\[([^\]]+)\]', rec['body']):
            caps |= capacity_macros(dim, overridable, defs)
        unlisted = sorted(caps - values)
        if unlisted:
            error('build-config check: public struct %s has arrays whose '
                  'length is set by %s, which can be overridden; a longer '
                  'array can fit into padding and move later members without '
                  'changing the size. Add value slots (WC_BCV) for %s to %s, '
                  'or allowlist the struct in UNCHECKED in %s.' %
                  (name, ', '.join(unlisted),
                   'it' if len(unlisted) == 1 else 'them', listname,
                   pathlib.Path(__file__).name), rec['path'])
            errors += 1
        if not rec['guards']:
            continue
        in_scope += 1
        unlisted = sorted(subword_macros(rec['body']) - features)
        if unlisted:
            name = '/'.join(sorted(rec['names']))
            error('build-config check: public struct %s has members guarded '
                  'by %s that are only bitfields, pointers or members narrower '
                  'than 8 bytes, which can fit into padding (a struct can be '
                  '16-byte aligned) without changing its size but move later '
                  'members. Add feature '
                  'bits (WC_BCF) for %s to %s.' %
                  (name, ', '.join(unlisted),
                   'it' if len(unlisted) == 1 else 'them', listname),
                  rec['path'])
            errors += 1
        if id(rec) in covered:
            continue
        checked += 1
        unlisted = sorted(guard_macros(rec['guards']) - features)
        if unlisted:
            name = '/'.join(sorted(rec['names']))
            error('build-config check: public struct %s has members guarded '
                  'by %s, which %s not fingerprinted. Add a size slot (WC_BCS) '
                  'or feature bits (WC_BCF) to %s, or allowlist the struct in '
                  'UNCHECKED in %s with the reason applications do not '
                  'depend on its layout.' %
                  (name, ', '.join(unlisted),
                   'is' if len(unlisted) == 1 else 'are', listname,
                   pathlib.Path(__file__).name), rec['path'])
            errors += 1

    # A header that changes a fingerprinted macro must be seen by both sides.
    reach = reachable_headers(root, layer['header'], layer['gate'])
    inc = include_conds(root / layer['header'])
    for p in sorted(root.glob('wolfssl/**/*.h')):
        rel = p.relative_to(root).as_posix()
        if rel in reach or rel == 'wolfssl/options.h' or \
                p.name == 'build_check_list.h':
            continue
        text = strip_comments(re.sub(r'\\\n', '', p.read_text(errors='replace')))
        for mac in re.findall(r'^\s*#\s*(?:define|undef)\s+(\w+)', text, re.M):
            if mac not in features:
                continue
            found.add((rel, mac))
            if (rel, mac) not in DERIVED and \
                    not guarded_like_include(root, rel, mac, inc,
                                             layer['gate']):
                error('build-config check: %s defines or undefines %s, which '
                      'is in %s, but %s does not always include it, so the '
                      'bit can depend on what the application included. '
                      'Include the header from %s unconditionally, guard the '
                      'change with the condition it includes the header '
                      'under, or make the list entry independent of the '
                      'header and add it to DERIVED in %s.' %
                      (rel, mac, listname, layer['header'], layer['header'],
                       pathlib.Path(__file__).name), rel)
                errors += 1

    # The library records a value only if its build_check.h sees the macro:
    # a header that defines it must be reachable from there. And when a
    # header build_check.h always includes defines it (a fallback, such as
    # types.h's WC_MAX_BLOCK_SIZE), every other header that can change it
    # must be always included too, or the application's value depends on
    # whether it included that header itself.
    reach_all = all_includes(root, layer['header'])
    for mac in sorted(values):
        homes = overridable.get(mac, set())
        if homes and not (homes & reach_all):
            error('build-config check: %s is recorded in %s, but none of the '
                  'headers that define it (%s) is included by %s, so the '
                  'library would always record it as unknown. Include one '
                  'from %s.' % (mac, listname, ', '.join(sorted(homes)),
                                layer['header'], layer['header']), listname)
            errors += 1
        # Every header that defines it, with the replacement texts.
        texts = {}
        for p in root.glob('wolfssl/**/*.h'):
            if p.name == 'build_check_list.h':
                continue
            body = strip_comments(re.sub(r'\\\n', '', p.read_text(errors='replace')))
            for t in re.findall(r'^\s*#\s*define\s+%s\b(?!\()[ \t]*(.*)$' %
                                re.escape(mac), body, re.M):
                texts.setdefault(p.relative_to(root).as_posix(),
                                 set()).add(t.strip())
        always = {h for h in texts if h in reach}
        base = set().union(*(texts[h] for h in always)) if always else set()
        missed = sorted(h for h in texts if h not in reach and
                        texts[h] - base and (h, mac) not in VALUE_HOMES and
                        not guarded_like_include(root, h, mac, inc,
                                                 layer['gate']))
        if always and missed:
            error('build-config check: %s is recorded in %s and always '
                  'defined by %s, but %s, which can give it another value, '
                  '%s not always included by %s, so the value can depend on '
                  'what the application included. Include %s from %s '
                  'unconditionally.' %
                  (mac, listname, ', '.join(sorted(always)), ', '.join(missed),
                   'is' if len(missed) == 1 else 'are', layer['header'],
                   'it' if len(missed) == 1 else 'them', layer['header']),
                  listname)
            errors += 1

    # Every fingerprinted macro should exist somewhere in the tree.
    corpus = []
    for pat in ('wolfssl/**/*.h', 'configure.ac', 'CMakeLists.txt',
                'cmake/*.in', 'cmake/*.cmake'):
        for p in root.glob(pat):
            if p.name != 'build_check_list.h' and p.is_file():
                corpus.append(p.read_text(errors='replace'))
    corpus = '\n'.join(corpus)
    for mac in sorted(features | values):
        if not re.search(r'\b%s\b' % re.escape(mac), corpus):
            error('build-config check: %s is listed in %s but appears in no '
                  'header or build file (typo or renamed macro?)' %
                  (mac, listname), listname)
            errors += 1
    for t in missing_sized:
        error('build-config check: size slot type %s is not defined in any '
              'public header' % t, listname)
        errors += 1

    summary = ('build-config check: %s: %d feature macros, %d sized types, '
               '%d values, %d structs covered by size, %d checked by macro' %
               (layer['name'], len(features), len(sized), len(values),
                sum(1 for r in structs if id(r) in covered and
                    layer['scope'](r['path'].as_posix())), checked))
    return errors, summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default='.')
    ap.add_argument('--verbose', action='store_true')
    args = ap.parse_args()
    root = pathlib.Path(args.root)
    errors = 0
    global SMALL
    SMALL = small_typedefs(root)

    # Collect every struct, keyed by each of its names. A name can have
    # several definitions (mp_int has one per math backend), so each name
    # maps to all of them.
    structs = []
    by_name = {}
    for p in public_headers(root):
        for names, body, guards, stack in find_structs(p):
            if not names:
                continue
            rec = {'names': names, 'body': body, 'guards': guards,
                   'stack': stack, 'path': p.relative_to(root)}
            structs.append(rec)
            for n in names:
                by_name.setdefault(n, []).append(rec)
    # typedef [struct|union] Tag Name; outside of definitions, including
    # plain aliases such as "typedef sp_int mp_int;".
    for p in public_headers(root):
        text = strip_comments(p.read_text(errors='replace'))
        for tag, name in re.findall(
                r'typedef\s+(?:(?:struct|union)\s+)?(\w+)\s+(\w+)\s*;', text):
            for rec in by_name.get(tag, []):
                rec['names'].add(name)
                if rec not in by_name.setdefault(name, []):
                    by_name[name].append(rec)

    for name in sorted(UNCHECKED):
        if name not in by_name:
            error('build-config check: allowlisted struct %s no longer '
                  'exists; remove it from UNCHECKED in %s' %
                  (name, pathlib.Path(__file__).name))
            errors += 1

    # Non-struct typedefs defined in one header as a pointer under some
    # conditions and an array (or scalar) under others: name -> (path,
    # macros that select between them). Alternatives of one shape, such as
    # word32 on different platforms, do not move members on their own.
    alt_types = {}
    for p in public_headers(root):
        seen = {}
        for name, shape, stack in find_typedefs(p):
            seen.setdefault(name, []).append((shape, stack))
        for name, alts in seen.items():
            if len({shape for shape, _ in alts}) > 1:
                alt_types[name] = (p.relative_to(root),
                                   distinguishing_macros(
                                       [stack for _, stack in alts]))

    found = set()
    summaries = []
    capacity = overridable_macros(root)
    for layer in LAYERS:
        e, summary = check_layer(root, layer, structs, by_name, found,
                                 capacity, alt_types)
        errors += e
        summaries.append(summary)
    for rel, mac in sorted(set(DERIVED) - found):
        error('build-config check: DERIVED entry %s %s is stale; remove it '
              'from %s' % (rel, mac, pathlib.Path(__file__).name))
        errors += 1

    # CMake passes WOLFSSL_DEFINITIONS to the library only; an application
    # sees a definition only through a #cmakedefine in cmake/options.h.in.
    # A fingerprinted macro CMake defines without one makes every
    # application differ from the library.
    fingerprinted = set()
    for layer in LAYERS:
        fingerprinted |= set(re.findall(
            r'WC_BC[FV](?:_NO|_UNKNOWN)?\(\s*\d+\s*,\s*(?:\d+\s*,\s*)?(\w+)\s*\)',
            (root / layer['list']).read_text()))
    cmake_defs = set()
    for p in [root / 'CMakeLists.txt'] + sorted(root.glob('cmake/**/*.cmake')):
        text = re.sub(r'#[^\n]*', '', p.read_text(errors='replace'))
        for appended in re.findall(
                r'list\s*\(\s*APPEND\s+WOLFSSL_DEFINITIONS\b([^)]*)\)', text):
            cmake_defs |= set(re.findall(r'-D(\w+)', appended))
        cmake_defs |= set(re.findall(
            r'set_wolfssl_definitions\s*\(\s*"?(\w+)', text))
    cmakedefines = set(re.findall(
        r'#cmakedefine\s+(\w+)',
        (root / 'cmake/options.h.in').read_text(errors='replace')))
    for mac in sorted((cmake_defs & fingerprinted) - cmakedefines):
        error('build-config check: CMake adds -D%s to WOLFSSL_DEFINITIONS, '
              'which is fingerprinted, but cmake/options.h.in has no '
              '#cmakedefine %s, so applications built against a CMake build '
              'never see it and always mismatch. Add one.' % (mac, mac),
              'cmake/options.h.in')
        errors += 1

    # The wolfCrypt check must not depend on the TLS layer: its header may
    # reach, under any condition, only wolfCrypt headers.
    for rel in sorted(all_includes(root, LAYERS[0]['header'])):
        if not rel.startswith('wolfssl/wolfcrypt/') and \
                rel not in WOLFCRYPT_MAY_REACH:
            error('build-config check: %s includes %s, directly or '
                  'indirectly; the wolfCrypt check must not depend on the '
                  'TLS layer' % (LAYERS[0]['header'], rel), rel)
            errors += 1

    if args.verbose or errors:
        for summary in summaries:
            print(summary)
        print('build-config check: %d structs allowlisted' % len(UNCHECKED))
    if errors:
        print('build-config check: %d error(s)' % errors)
        return 1
    print('build-config check: OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
