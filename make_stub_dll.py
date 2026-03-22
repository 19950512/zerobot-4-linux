#!/usr/bin/env python3
"""
Create a minimal 64-bit Windows PE DLL stub for Windows.Storage.AccessCache.
Provides a valid IActivationFactory and IStorageApplicationPermissionsStatics.

Layout:
  .text : code functions
  .rdata: vtables + objects
  .edata: export table
  .reloc: base relocations (for ASLR)
"""
import struct

IMAGE_BASE = 0x10000000
TEXT_RVA   = 0x1000
RDATA_RVA  = 0x2000
EDATA_RVA  = 0x3000
RELOC_RVA  = 0x4000
FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000

# IID_IStorageApplicationPermissionsStatics = {4391dfaa-d033-48f9-8060-3ec847d2e3f1}
# As two 64-bit little-endian values:
#   low: 0x48f9_0033_d0_aa_df91_43 (Data1+Data2+Data3+Data4[0..3])
#   Actually:  4391dfaa = data1, d033 = data2, 48f9 = data3, 80 60 3e c8 47 d2 e3 f1 = data4
#   Memory layout (LE): aa df 91 43 33 d0 f9 48 80 60 3e c8 47 d2 e3 f1
STATICS_IID_LO = 0x48F9D033AA_DF9143  # bytes 0-7 of IID in memory
STATICS_IID_HI = 0xF1E3D247C83E6080  # bytes 8-15 of IID in memory
# Let me double-check: {4391dfaa-d033-48f9-8060-3ec847d2e3f1}
# Byte representation (little-endian fields):
#   Data1: 4391dfaa -> aa df 91 43
#   Data2: d033     -> 33 d0
#   Data3: 48f9     -> f9 48
#   Data4: 80 60 3e c8 47 d2 e3 f1 (big-endian as stored)
# So as uint64_t pair:
#   q0 (bytes 0-7): aa df 91 43 33 d0 f9 48 -> 0x48f9d033aa_df9143... wait
#   q0 = struct.unpack('<Q', b'\xaa\xdf\x91\x43\x33\xd0\xf9\x48')[0]
#   q1 = struct.unpack('<Q', b'\x80\x60\x3e\xc8\x47\xd2\xe3\xf1')[0]
IID_STATICS_Q0 = struct.unpack('<Q', b'\xaa\xdf\x91\x43\x33\xd0\xf9\x48')[0]
IID_STATICS_Q1 = struct.unpack('<Q', b'\x80\x60\x3e\xc8\x47\xd2\xe3\xf1')[0]

# IID_IActivationFactory = {00000035-0000-0000-C000-000000000046}
IID_ACTFACT_Q0 = struct.unpack('<Q', b'\x35\x00\x00\x00\x00\x00\x00\x00')[0]
IID_ACTFACT_Q1 = struct.unpack('<Q', b'\xC0\x00\x00\x00\x00\x00\x00\x46')[0]

# IID_IInspectable = {AF86E2E0-B12D-4C6A-9C5A-D7AA65101E90}
IID_INSPECT_Q0 = struct.unpack('<Q', b'\xe0\xe2\x86\xaf\x2d\xb1\x6a\x4c')[0]
IID_INSPECT_Q1 = struct.unpack('<Q', b'\x9c\x5a\xd7\xaa\x65\x10\x1e\x90')[0]

# IID_IUnknown = {00000000-0000-0000-C000-000000000046}
IID_IUNK_Q0 = struct.unpack('<Q', b'\x00\x00\x00\x00\x00\x00\x00\x00')[0]
IID_IUNK_Q1 = struct.unpack('<Q', b'\xC0\x00\x00\x00\x00\x00\x00\x46')[0]

# ---- Helper to emit x86-64 code ----
text_data = bytearray(0x400)
text_data[:] = bytes([0xCC]) * len(text_data)

code_pos = [0]
def emit(b):
    d = bytes(b)
    p = code_pos[0]
    text_data[p:p+len(d)] = d
    code_pos[0] += len(d)
    return p

def align_code(n=16):
    p = code_pos[0]
    pad = (-p) % n
    if pad:
        emit([0xCC] * pad)

def rip_rel(target_rva, insn_end_rva):
    """Compute RIP-relative offset."""
    return target_rva - insn_end_rva

# ---- stub_enotimpl: set [rdx]=NULL, return E_NOTIMPL ----
# Used for GetRuntimeClassName, ActivateInstance, get_FutureAccessList, get_MostRecentlyUsedList
def make_null_notimpl():
    p = emit([
        0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00,  # mov qword [rdx], 0
        0xB8, 0x01, 0x40, 0x00, 0x80,               # mov eax, E_NOTIMPL
        0xC3,                                        # ret
    ])
    return p

# ---- stub_ok: return S_OK ----
def make_ok():
    p = emit([0x31, 0xC0, 0xC3])  # xor eax,eax; ret
    return p

# ---- stub_addref: return 2 ----
def make_addref():
    p = emit([0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3])
    return p

# ---- stub_release: return 1 ----
def make_release():
    p = emit([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3])
    return p

# ---- stub_getiids: *count=0, *iids=NULL, return S_OK ----
# rcx=this, rdx=count*, r8=iids*
def make_getiids():
    p = emit([
        0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00,  # mov qword [rdx], 0
        0x49, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,  # mov qword [r8], 0
        0x31, 0xC0,                                  # xor eax, eax
        0xC3,                                        # ret
    ])
    return p

# ---- stub_gettrust: *trust=BaseTrust(0), return S_OK ----
def make_gettrust():
    p = emit([
        0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00,  # mov qword [rdx], 0
        0x31, 0xC0,                                  # xor eax, eax
        0xC3,                                        # ret
    ])
    return p

# ---- QueryInterface for our factory ----
# Accepts: IUnknown, IInspectable, IActivationFactory, IStorageApplicationPermissionsStatics
# rcx=this, rdx=riid (const GUID*), r8=ppv (void**)
# For accepted IIDs: *ppv = STATICS_OBJ (a fixed statics object), return S_OK
# For IActivationFactory/IUnknown/IInspectable: *ppv = this (our factory), return S_OK
# For unknown: *ppv = NULL, return E_NOINTERFACE (0x80004002)
#
# Efficient comparison: compare 16 bytes as two uint64s
# We compare q0 = [rdx], q1 = [rdx+8]
#
# For simplicity: return our statics_obj for IStorageApplicationPermissionsStatics
# return this for all other accepted IIDs (factory implements IActivationFactory)
# The statics_obj pointer is in .rdata (need RIP-relative load)
#
# To make this work, we'll build the QI function AFTER we know where the statics object is.
# Use a placeholder for now, fix it up later.

PLACEHOLDER_QI_POS = code_pos[0]

def make_factory_qi(statics_va):
    """Generate factory QueryInterface with known statics VA."""
    p = code_pos[0]
    code = []
    # Compare IID to IID_IStorageApplicationPermissionsStatics
    # if (q0 == STATICS_IID_Q0 && q1 == STATICS_IID_Q1):
    #     *ppv = statics_obj; return S_OK
    # else if accepted (IUnknown etc):
    #     *ppv = this; return S_OK
    # else:
    #     *ppv = NULL; return E_NOINTERFACE

    # Load IID quadwords
    code += [0x48, 0x8B, 0x02]              # mov rax, [rdx]      (q0)
    code += [0x48, 0x8B, 0x4A, 0x08]        # mov rcx_2, [rdx+8]  -- but rcx is 'this'!
    # Use r9 and r10 as temp registers
    code += [0x4C, 0x8B, 0x0A]              # mov r9,  [rdx]      (q0)
    code += [0x4C, 0x8B, 0x52, 0x08]        # mov r10, [rdx+8]    (q1)

    # Check for IStorageApplicationPermissionsStatics
    code += [0x49, 0xB8] + list(struct.pack('<Q', IID_STATICS_Q0))   # mov r8_tmp, IID_q0 -- can't use r8!
    # Use r11
    code += [0x49, 0xBB] + list(struct.pack('<Q', IID_STATICS_Q0))   # mov r11, IID_q0
    code += [0x4D, 0x39, 0xD9]              # cmp r9, r11
    code += [0x75, 0x00]                     # jne +0 (placeholder, fill later)
    jne1_pos = len(code) - 1  # offset of displacement byte
    code += [0x49, 0xBB] + list(struct.pack('<Q', IID_STATICS_Q1))   # mov r11, IID_q1
    code += [0x4D, 0x39, 0xDA]              # cmp r10, r11
    code += [0x75, 0x00]                     # jne +0 (placeholder)
    jne2_pos = len(code) - 1
    # IID matches! Set *ppv = statics_va (using RIP-relative or immediate)
    statics_rel = statics_va - (IMAGE_BASE + TEXT_RVA + p + len(code) + 7)
    code += [0x48, 0x8D, 0x05] + list(struct.pack('<i', statics_rel))  # lea rax, [rip+statics_off]
    code += [0x49, 0x89, 0x00]              # mov [r8], rax  (*ppv = statics)
    code += [0x31, 0xC0, 0xC3]              # xor eax,eax; ret (S_OK)

    # Patch jne targets
    after_statics_check = len(code)
    code[jne1_pos] = after_statics_check - (jne1_pos + 1)
    code[jne2_pos] = after_statics_check - (jne2_pos + 1)

    # Check for IActivationFactory
    code += [0x49, 0xBB] + list(struct.pack('<Q', IID_ACTFACT_Q0))
    code += [0x4D, 0x39, 0xD9]
    code += [0x75, 0x00]
    jne3_pos = len(code) - 1
    code += [0x49, 0xBB] + list(struct.pack('<Q', IID_ACTFACT_Q1))
    code += [0x4D, 0x39, 0xDA]
    code += [0x75, 0x00]
    jne4_pos = len(code) - 1

    # IActivationFactory matches, fall through to "return this"
    after_actfact_check = len(code)

    # Check for IInspectable
    code += [0x49, 0xBB] + list(struct.pack('<Q', IID_INSPECT_Q0))
    code += [0x4D, 0x39, 0xD9]
    code += [0x75, 0x00]
    jne5_pos = len(code) - 1
    code += [0x49, 0xBB] + list(struct.pack('<Q', IID_INSPECT_Q1))
    code += [0x4D, 0x39, 0xDA]
    code += [0x75, 0x00]
    jne6_pos = len(code) - 1

    # Check for IUnknown (q0 = 0, q1 = same as IActivationFactory)
    after_inspect_check = len(code)
    code += [0x4D, 0x85, 0xC9]              # test r9, r9 (q0 == 0?)
    code += [0x75, 0x00]
    jne7_pos = len(code) - 1
    code += [0x49, 0xBB] + list(struct.pack('<Q', IID_IUNK_Q1))
    code += [0x4D, 0x39, 0xDA]
    code += [0x75, 0x00]
    jne8_pos = len(code) - 1

    # Return this (factory object)
    after_unknown_check = len(code)
    code[jne3_pos] = after_actfact_check - (jne3_pos + 1)
    code[jne4_pos] = after_actfact_check - (jne4_pos + 1)
    code[jne5_pos] = after_inspect_check - (jne5_pos + 1)
    code[jne6_pos] = after_inspect_check - (jne6_pos + 1)
    code[jne7_pos] = after_unknown_check - (jne7_pos + 1)
    code[jne8_pos] = after_unknown_check - (jne8_pos + 1)
    # *ppv = rcx (this = factory object); return S_OK
    code += [0x49, 0x89, 0x08]              # mov [r8], rcx (*ppv = this)
    code += [0x31, 0xC0, 0xC3]              # xor eax,eax; ret

    # E_NOINTERFACE path
    after_accepted = len(code)
    code[jne3_pos] = after_actfact_check - (jne3_pos + 1)  # re-patch for IActivationFactory -> "return this" path
    # Actually the jne4 patch should jump to E_NOINTERFACE only if BOTH q0 and q1 don't match
    # Fix: jne after first comparison should jump to E_NOINTERFACE only if q0 doesn't match
    # When q0 matches but q1 doesn't, we still fail - jump to next check
    # This is correct: jne from cmp(q0) skips to next check

    # For now, "not found" path is after all checks
    # The jne's from unmatched checks need to jump here
    # Actually, let me restructure: all jne's jump to a "no match, try next" label
    # Let me just recalculate - this logic is getting complex.

    # The E_NOINTERFACE path follows the last check
    code += [0x49, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00]  # mov qword [r8], 0
    code += [0xB8, 0x02, 0x40, 0x00, 0x80]               # mov eax, E_NOINTERFACE
    code += [0xC3]                                         # ret

    return bytes(code)

# Actually, this is getting way too complex with forward references.
# Let me use a simpler, cleaner approach.

# ---- Simple approach ----
# Reset and use a simpler design

code_pos[0] = 0
text_data[:] = bytes([0xCC]) * len(text_data)

# Function table (will be built up)
funcs = {}

# ---- ret_ok: return S_OK ----
align_code(4)
funcs['ret_ok'] = emit([0x31, 0xC0, 0xC3])

# ---- ret_enotimpl: set [rdx]=0, return E_NOTIMPL ----
align_code(4)
funcs['ret_enotimpl'] = emit([
    0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00,
    0xB8, 0x01, 0x40, 0x00, 0x80, 0xC3,
])

# ---- addref: return 2 ----
align_code(4)
funcs['addref'] = emit([0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3])

# ---- release: return 1 ----
align_code(4)
funcs['release'] = emit([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3])

# ---- getiids: *count=0, *iids=NULL, return S_OK ----
align_code(4)
funcs['getiids'] = emit([
    0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x49, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x31, 0xC0, 0xC3,
])

# ---- gettrust: *trust=0, return S_OK ----
align_code(4)
funcs['gettrust'] = emit([
    0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x31, 0xC0, 0xC3,
])

# ---- e_nointerface: *ppv=NULL, return E_NOINTERFACE ----
align_code(4)
funcs['nointerface'] = emit([
    0x49, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,  # mov qword [r8], 0
    0xB8, 0x02, 0x40, 0x00, 0x80,               # mov eax, E_NOINTERFACE
    0xC3,                                        # ret
])

# ---- Factory QueryInterface ----
# Simple: accept IActivationFactory, IInspectable, IUnknown -> return this
#         accept IStorageApplicationPermissionsStatics -> return (this+0)
#         [Actually, we'll return the statics object from .rdata]
#         reject all else -> E_NOINTERFACE
#
# For simplicity, just have one shared function for both factory and statics QI
# that always returns 'this' for supported IIDs.
# The statics object will have the same vtable as factory but with extra methods.

# Load r9=[rdx] (IID q0), r10=[rdx+8] (IID q1)
# We need scratch registers. Use rax, r9, r10, r11.
# Save rcx (this) in rax since rcx might be clobbered.

# Factory QI - will use LEA to get factory address for IStorageApplicationPermissionsStatics
# First, let's decide the .rdata layout:
# .rdata+0x000: factory_vtbl (7*8 = 56 bytes)
# .rdata+0x038: [padding to 0x40]
# .rdata+0x040: factory object = {&factory_vtbl}
# .rdata+0x048: [padding to 0x80]
# .rdata+0x080: statics_vtbl (9*8 = 72 bytes = 0x48)
# .rdata+0x0C8: [padding to 0xC0]  -- 0x80+0x48=0xC8, pad to 0xD0
# .rdata+0x0C0: statics object = {&statics_vtbl}
# Actually: statics needs 9 vtable entries:
#   0-5: IInspectable methods (QI, AddRef, Release, GetIids, GetRuntimeClassName, GetTrustLevel)
#   6: get_FutureAccessList
#   7: get_MostRecentlyUsedList

FACTORY_VTBL_OFF  = 0x000  # 7*8 = 56 bytes
FACTORY_OBJ_OFF   = 0x040  # 8 bytes
STATICS_VTBL_OFF  = 0x080  # 9*8 = 72 bytes
STATICS_OBJ_OFF   = 0x0D0  # 8 bytes

FACTORY_VTBL_VA = IMAGE_BASE + RDATA_RVA + FACTORY_VTBL_OFF
FACTORY_OBJ_VA  = IMAGE_BASE + RDATA_RVA + FACTORY_OBJ_OFF
STATICS_VTBL_VA = IMAGE_BASE + RDATA_RVA + STATICS_VTBL_OFF
STATICS_OBJ_VA  = IMAGE_BASE + RDATA_RVA + STATICS_OBJ_OFF

align_code(16)
factory_qi_start = code_pos[0]

# Factory QueryInterface
# rcx=this(factory_obj), rdx=riid, r8=ppv
# Returns statics_obj for IStorageApplicationPermissionsStatics, self for known, E_NOINTERFACE otherwise
def build_qi(self_is_statics=False):
    """Build a QueryInterface function.

    self_is_statics=False: factory QI (also accepts IStorageApplicationPermissionsStatics -> returns statics)
    self_is_statics=True: statics QI (also accepts IStorageApplicationPermissionsStatics -> returns self)
    """
    p = code_pos[0]
    # Load IID q0 and q1
    emit([0x4C, 0x8B, 0x0A])              # mov r9,  [rdx]
    emit([0x4C, 0x8B, 0x52, 0x08])        # mov r10, [rdx+8]

    # Save ppv in r11 (r8 might get clobbered by lea)
    emit([0x4D, 0x89, 0xC3])              # mov r11, r8

    # Helper: compare r9:r10 with given IID
    # Returns offset of jmp-not-equal instruction's displacement byte
    def check_iid(q0, q1):
        emit([0x48, 0xB8] + list(struct.pack('<Q', q0)))   # mov rax, q0
        emit([0x4C, 0x39, 0xC8])                           # cmp r9, rax
        emit([0x75, 0x00])                                  # jne +placeholder
        jne1 = code_pos[0] - 1
        emit([0x48, 0xB8] + list(struct.pack('<Q', q1)))   # mov rax, q1
        emit([0x4C, 0x39, 0xD0])                           # cmp r10, rax
        emit([0x75, 0x00])                                  # jne +placeholder
        jne2 = code_pos[0] - 1
        return jne1, jne2

    def patch_jne(jne_pos):
        """Patch jne displacement to jump to current position."""
        disp = code_pos[0] - (jne_pos + 1)
        assert 0 <= disp <= 127, f"Jump too far: {disp}"
        text_data[TEXT_RVA + jne_pos - TEXT_RVA] = disp
        # Actually, text_data is indexed from 0, and positions are relative to section start
        text_data[jne_pos] = disp

    # Check IStorageApplicationPermissionsStatics
    jne1, jne2 = check_iid(IID_STATICS_Q0, IID_STATICS_Q1)
    # Match: return statics obj
    if self_is_statics:
        # Return self (statics obj = this = rcx... but we saved ppv in r11)
        # Actually r11 now holds ppv. Store rcx into [r11]
        emit([0x49, 0x89, 0x0B])          # mov [r11], rcx  (*ppv = this)
    else:
        # Return statics object (RIP-relative)
        cur = code_pos[0]
        statics_rip_off = STATICS_OBJ_VA - (IMAGE_BASE + TEXT_RVA + cur + 7)
        emit([0x48, 0x8D, 0x05] + list(struct.pack('<i', statics_rip_off)))  # lea rax, statics_obj
        emit([0x49, 0x89, 0x03])          # mov [r11], rax  (*ppv = statics_obj)
    emit([0x31, 0xC0, 0xC3])              # xor eax,eax; ret

    next_check_pos1 = code_pos[0]
    patch_jne(jne1)
    patch_jne(jne2)

    # Check IActivationFactory
    jne1, jne2 = check_iid(IID_ACTFACT_Q0, IID_ACTFACT_Q1)
    # Match: return self
    emit([0x49, 0x89, 0x0B])              # mov [r11], rcx
    emit([0x31, 0xC0, 0xC3])

    next_check_pos2 = code_pos[0]
    patch_jne(jne1); patch_jne(jne2)

    # Check IInspectable
    jne1, jne2 = check_iid(IID_INSPECT_Q0, IID_INSPECT_Q1)
    emit([0x49, 0x89, 0x0B])
    emit([0x31, 0xC0, 0xC3])

    next_check_pos3 = code_pos[0]
    patch_jne(jne1); patch_jne(jne2)

    # Check IUnknown (q0=0, q1=IActivationFactory q1)
    jne1, jne2 = check_iid(IID_IUNK_Q0, IID_IUNK_Q1)
    emit([0x49, 0x89, 0x0B])
    emit([0x31, 0xC0, 0xC3])

    next_check_pos4 = code_pos[0]
    patch_jne(jne1); patch_jne(jne2)

    # E_NOINTERFACE
    emit([0x49, 0xC7, 0x03, 0x00, 0x00, 0x00, 0x00])  # mov qword [r11], 0
    emit([0xB8, 0x02, 0x40, 0x00, 0x80])               # mov eax, E_NOINTERFACE
    emit([0xC3])

    return p

align_code(16)
factory_qi_start = code_pos[0]
build_qi(self_is_statics=False)

align_code(16)
statics_qi_start = code_pos[0]
build_qi(self_is_statics=True)

align_code(16)
funcs['addref']     = emit([0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3])
align_code(4)
funcs['release']    = emit([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3])
align_code(4)
funcs['getiids']    = emit([0x48,0xC7,0x02,0x00,0x00,0x00,0x00, 0x49,0xC7,0x00,0x00,0x00,0x00,0x00, 0x31,0xC0,0xC3])
align_code(4)
funcs['getrn']      = emit([0x48,0xC7,0x02,0x00,0x00,0x00,0x00, 0xB8,0x01,0x40,0x00,0x80,0xC3])  # *name=0, E_NOTIMPL
align_code(4)
funcs['gettrust']   = emit([0x48,0xC7,0x02,0x00,0x00,0x00,0x00, 0x31,0xC0,0xC3])  # *trust=0, S_OK
align_code(4)
funcs['activate']   = emit([0x48,0xC7,0x02,0x00,0x00,0x00,0x00, 0xB8,0x01,0x40,0x00,0x80,0xC3])  # *inst=0, E_NOTIMPL
align_code(4)
funcs['futureaccl'] = emit([0x48,0xC7,0x02,0x00,0x00,0x00,0x00, 0xB8,0x01,0x40,0x00,0x80,0xC3])  # *list=0, E_NOTIMPL
align_code(4)
funcs['mrulist']    = emit([0x48,0xC7,0x02,0x00,0x00,0x00,0x00, 0xB8,0x01,0x40,0x00,0x80,0xC3])  # *list=0, E_NOTIMPL

# DllGetActivationFactory(HSTRING classid, IActivationFactory** factory)
# rcx=classid (unused), rdx=factory_out
align_code(16)
dll_factory_start = code_pos[0]
factory_rip_off = FACTORY_OBJ_VA - (IMAGE_BASE + TEXT_RVA + code_pos[0] + 7)
emit([0x48, 0x8D, 0x05] + list(struct.pack('<i', factory_rip_off)))  # lea rax, factory_obj
emit([0x48, 0x89, 0x02])   # mov [rdx], rax
emit([0x31, 0xC0, 0xC3])   # xor eax,eax; ret

# DllMain -> return TRUE
align_code(4)
dllmain_start = code_pos[0]
emit([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3])

text_size = code_pos[0]
print(f"Code size: {text_size} bytes")

# ---- Build .rdata ----
rdata_data = bytearray(0x100)

def write_va(buf, off, va):
    struct.pack_into('<Q', buf, off, va)

def T(name):
    return IMAGE_BASE + TEXT_RVA + funcs[name]

# Factory vtable (7 entries: QI, AddRef, Release, GetIids, GetRn, GetTrust, ActivateInstance)
write_va(rdata_data, FACTORY_VTBL_OFF + 0*8, IMAGE_BASE + TEXT_RVA + factory_qi_start)
write_va(rdata_data, FACTORY_VTBL_OFF + 1*8, T('addref'))
write_va(rdata_data, FACTORY_VTBL_OFF + 2*8, T('release'))
write_va(rdata_data, FACTORY_VTBL_OFF + 3*8, T('getiids'))
write_va(rdata_data, FACTORY_VTBL_OFF + 4*8, T('getrn'))
write_va(rdata_data, FACTORY_VTBL_OFF + 5*8, T('gettrust'))
write_va(rdata_data, FACTORY_VTBL_OFF + 6*8, T('activate'))

# Factory object = {vtable_ptr}
write_va(rdata_data, FACTORY_OBJ_OFF, FACTORY_VTBL_VA)

# Statics vtable (9 entries: QI, AddRef, Release, GetIids, GetRn, GetTrust, FutureAccList, MRUList + spare)
write_va(rdata_data, STATICS_VTBL_OFF + 0*8, IMAGE_BASE + TEXT_RVA + statics_qi_start)
write_va(rdata_data, STATICS_VTBL_OFF + 1*8, T('addref'))
write_va(rdata_data, STATICS_VTBL_OFF + 2*8, T('release'))
write_va(rdata_data, STATICS_VTBL_OFF + 3*8, T('getiids'))
write_va(rdata_data, STATICS_VTBL_OFF + 4*8, T('getrn'))
write_va(rdata_data, STATICS_VTBL_OFF + 5*8, T('gettrust'))
write_va(rdata_data, STATICS_VTBL_OFF + 6*8, T('futureaccl'))
write_va(rdata_data, STATICS_VTBL_OFF + 7*8, T('mrulist'))
write_va(rdata_data, STATICS_VTBL_OFF + 8*8, T('activate'))  # spare

# Statics object
write_va(rdata_data, STATICS_OBJ_OFF, STATICS_VTBL_VA)

# ---- Build .edata ----
DLL_NAME   = b"windows.storage.accesscache.dll\x00"
FUNC1_NAME = b"DllGetActivationFactory\x00"
FUNC2_NAME = b"DllMain\x00"

STR_OFF    = 64  # after 40+8+8+4=60 byte header, padded to 64
DNAME_OFF  = STR_OFF
F1NAME_OFF = DNAME_OFF + len(DLL_NAME)
F2NAME_OFF = F1NAME_OFF + len(FUNC1_NAME)
edata_size = (F2NAME_OFF + len(FUNC2_NAME) + 15) & ~15

edata_data = bytearray(edata_size)
struct.pack_into('<IIHH', edata_data, 0, 0, 0, 0, 0)  # chars, ts, versions
struct.pack_into('<I', edata_data, 12, EDATA_RVA + DNAME_OFF)
struct.pack_into('<I', edata_data, 16, 1)   # ordinal base
struct.pack_into('<I', edata_data, 20, 2)   # NumFunctions
struct.pack_into('<I', edata_data, 24, 2)   # NumNames
struct.pack_into('<I', edata_data, 28, EDATA_RVA + 40)  # AddressOfFunctions
struct.pack_into('<I', edata_data, 32, EDATA_RVA + 48)  # AddressOfNames
struct.pack_into('<I', edata_data, 36, EDATA_RVA + 56)  # AddressOfNameOrdinals
struct.pack_into('<I', edata_data, 40, TEXT_RVA + dll_factory_start)
struct.pack_into('<I', edata_data, 44, TEXT_RVA + dllmain_start)
struct.pack_into('<I', edata_data, 48, EDATA_RVA + F1NAME_OFF)
struct.pack_into('<I', edata_data, 52, EDATA_RVA + F2NAME_OFF)
struct.pack_into('<HH', edata_data, 56, 0, 1)
edata_data[DNAME_OFF:DNAME_OFF+len(DLL_NAME)]   = DLL_NAME
edata_data[F1NAME_OFF:F1NAME_OFF+len(FUNC1_NAME)] = FUNC1_NAME
edata_data[F2NAME_OFF:F2NAME_OFF+len(FUNC2_NAME)] = FUNC2_NAME

# ---- Build .reloc ----
# All 16 absolute addresses in .rdata (VAs that need patching)
reloc_addrs = (
    [FACTORY_VTBL_OFF + i*8 for i in range(7)] +  # factory vtable entries
    [FACTORY_OBJ_OFF] +                            # factory vtable ptr
    [STATICS_VTBL_OFF + i*8 for i in range(9)] +  # statics vtable entries
    [STATICS_OBJ_OFF]                              # statics vtable ptr
)
# All are in RDATA page (RVA 0x2000, so page base = 0x2000)
assert all(a < 0x1000 for a in reloc_addrs), "All must be within one page"

reloc_entries = [struct.pack('<H', (0xA << 12) | a) for a in reloc_addrs]
reloc_block = struct.pack('<II', RDATA_RVA, 8 + len(reloc_addrs)*2) + b''.join(reloc_entries)
# Pad to even size
if len(reloc_block) % 2:
    reloc_block += b'\x00\x00'
reloc_size = (len(reloc_block) + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)
reloc_data = bytearray(reloc_size)
reloc_data[:len(reloc_block)] = reloc_block

# ---- Build PE ----
PE_OFFSET   = 0x40
COFF_OFFSET = PE_OFFSET + 4
OPT_OFFSET  = COFF_OFFSET + 20
OPT_SIZE    = 240
SECT_OFFSET = OPT_OFFSET + OPT_SIZE
HDR_SIZE    = SECT_OFFSET + 4 * 40
HDR_FILE_SZ = (HDR_SIZE + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)

TEXT_RSIZ  = (text_size + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)
TEXT_FOFF  = HDR_FILE_SZ
RDATA_FOFF = TEXT_FOFF  + TEXT_RSIZ
EDATA_FOFF = RDATA_FOFF + FILE_ALIGN
EDATA_RSIZ = (edata_size + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)
RELOC_FOFF = EDATA_FOFF  + EDATA_RSIZ
FILE_SIZE  = RELOC_FOFF  + reloc_size

pe = bytearray(FILE_SIZE)
pe[0:2] = b'MZ'
struct.pack_into('<H', pe, 0x3C, PE_OFFSET)
pe[PE_OFFSET:PE_OFFSET+4] = b'PE\x00\x00'
struct.pack_into('<HHIIIHH', pe, COFF_OFFSET, 0x8664, 4, 0, 0, 0, OPT_SIZE, 0x2022)

O = OPT_OFFSET
struct.pack_into('<H',  pe, O,     0x20B)
struct.pack_into('<BB', pe, O+2,   14, 0)
struct.pack_into('<I',  pe, O+4,   text_size)
struct.pack_into('<I',  pe, O+8,   len(rdata_data)+edata_size)
struct.pack_into('<I',  pe, O+12,  0)
struct.pack_into('<I',  pe, O+16,  TEXT_RVA + dllmain_start)
struct.pack_into('<I',  pe, O+20,  TEXT_RVA)
struct.pack_into('<Q',  pe, O+24,  IMAGE_BASE)
struct.pack_into('<I',  pe, O+32,  SECT_ALIGN)
struct.pack_into('<I',  pe, O+36,  FILE_ALIGN)
struct.pack_into('<HH', pe, O+40,  10, 0)
struct.pack_into('<HH', pe, O+44,  0, 0)
struct.pack_into('<HH', pe, O+48,  10, 0)
struct.pack_into('<I',  pe, O+52,  0)
img_size = (RELOC_RVA + reloc_size + SECT_ALIGN - 1) & ~(SECT_ALIGN - 1)
struct.pack_into('<I',  pe, O+56,  img_size)
struct.pack_into('<I',  pe, O+60,  HDR_FILE_SZ)
struct.pack_into('<I',  pe, O+64,  0)
struct.pack_into('<H',  pe, O+68,  2)
struct.pack_into('<H',  pe, O+70,  0x0140)  # NX_COMPAT | DYNAMIC_BASE (with .reloc)
struct.pack_into('<Q',  pe, O+72,  0x100000)
struct.pack_into('<Q',  pe, O+80,  0x1000)
struct.pack_into('<Q',  pe, O+88,  0x100000)
struct.pack_into('<Q',  pe, O+96,  0x1000)
struct.pack_into('<I',  pe, O+104, 0)
struct.pack_into('<I',  pe, O+108, 16)
struct.pack_into('<II', pe, O+112, EDATA_RVA, edata_size)           # dir[0]=exports
struct.pack_into('<II', pe, O+112 + 5*8, RELOC_RVA, len(reloc_block))  # dir[5]=reloc

def write_sect(pe, off, name, vsz, vrva, rsz, roff, chars):
    pe[off:off+8] = name.encode().ljust(8, b'\x00')[:8]
    struct.pack_into('<IIIIIIHHI', pe, off+8, vsz, vrva, rsz, roff, 0, 0, 0, 0, chars)

write_sect(pe, SECT_OFFSET,     '.text',  text_size,       TEXT_RVA,  TEXT_RSIZ,  TEXT_FOFF,  0x60000020)
write_sect(pe, SECT_OFFSET+40,  '.rdata', len(rdata_data), RDATA_RVA, FILE_ALIGN, RDATA_FOFF, 0x40000040)
write_sect(pe, SECT_OFFSET+80,  '.edata', edata_size,      EDATA_RVA, EDATA_RSIZ, EDATA_FOFF, 0x40000040)
write_sect(pe, SECT_OFFSET+120, '.reloc', len(reloc_block),RELOC_RVA, reloc_size, RELOC_FOFF, 0x42000040)

pe[TEXT_FOFF:TEXT_FOFF+len(text_data)]    = text_data
pe[RDATA_FOFF:RDATA_FOFF+len(rdata_data)] = rdata_data
pe[EDATA_FOFF:EDATA_FOFF+len(edata_data)] = edata_data
pe[RELOC_FOFF:RELOC_FOFF+len(reloc_data)] = reloc_data

import sys
output = sys.argv[1] if len(sys.argv) > 1 else '/tmp/windows.storage.accesscache.dll'
with open(output, 'wb') as f:
    f.write(pe)
print(f"Written {len(pe)} bytes to {output}")

import subprocess
r = subprocess.run(['file', output], capture_output=True, text=True)
print(r.stdout.strip())
