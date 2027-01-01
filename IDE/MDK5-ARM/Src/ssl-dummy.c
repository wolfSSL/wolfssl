/* ssl-dummy.c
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


#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>

Signer* GetCA(WOLFSSL_CERT_MANAGER* cm, byte* hash)
{
    return NULL;
}

Signer* GetCAByName(WOLFSSL_CERT_MANAGER* cm, byte* hash)
{
    return NULL;
}

Signer* GetCAByNameSkip(WOLFSSL_CERT_MANAGER* cm, byte* hash,
    const Signer* skip)
{
    return NULL;
}

#ifdef WOLFSSL_SYS_CA_CERTS
Signer* GetCASide(WOLFSSL_CERT_MANAGER* cm, byte* hash, byte side)
{
    return NULL;
}

Signer* GetCAByNameSide(WOLFSSL_CERT_MANAGER* cm, byte* hash,
    const Signer* skip, byte side)
{
    return NULL;
}

Signer* wolfssl_local_GetCAByKeyIdSide(WOLFSSL_CERT_MANAGER* cm,
    const byte* keyId, const byte* nameHash, byte side)
{
    return NULL;
}
#endif

Signer* wolfssl_local_GetCAForSigHash(WOLFSSL_CERT_MANAGER* cm,
    const Signer* ca, const byte* issuerHash, const byte* sigHash)
{
    return NULL;
}

Signer* wolfssl_local_GetCAByKeyId(WOLFSSL_CERT_MANAGER* cm,
    const byte* keyId, const byte* nameHash)
{
    return NULL;
}
