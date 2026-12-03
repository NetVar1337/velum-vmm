// Shared de-branded naming. The control device, its DOS symlink and the
// transient stealth-load service key all derive from the machine GUID, so
// neither the kernel driver nor the console carries a product-identifying
// object name, and a fresh console process can recompute every name without
// any persisted state. FNV-1a over the lowercased UTF-16 code units keeps the
// derivation identical on both sides; the result is 16 lowercase hex chars.
#pragma once

#define HV_STEALTH_NAME_CHARS 16u

static __inline unsigned long long HvStealthHash(const unsigned short *Text)
{
    unsigned long long hash = 14695981039346656037ull;
    while (*Text != 0) {
        unsigned short ch = *Text++;
        if (ch >= (unsigned short)'A' && ch <= (unsigned short)'Z') {
            ch = (unsigned short)(ch - (unsigned short)'A' + (unsigned short)'a');
        }
        hash ^= (unsigned long long)(ch & 0xFFu);
        hash *= 1099511628211ull;
        hash ^= (unsigned long long)(ch >> 8);
        hash *= 1099511628211ull;
    }
    return hash;
}

// Out must hold HV_STEALTH_NAME_CHARS + 1 code units.
static __inline void HvStealthNameFromGuid(const unsigned short *MachineGuid,
    unsigned short *Out)
{
    static const unsigned short digits[] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    unsigned long long hash = HvStealthHash(MachineGuid);
    unsigned int i;
    for (i = 0; i < HV_STEALTH_NAME_CHARS; ++i) {
        Out[i] = digits[(hash >> ((HV_STEALTH_NAME_CHARS - 1u - i) * 4u)) & 0xFu];
    }
    Out[HV_STEALTH_NAME_CHARS] = 0;
}
