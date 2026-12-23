/*!
    \defgroup 3DES Algorithms - 3DES
    \defgroup AES Algorithms - AES
    \defgroup ARC4 Algorithms - ARC4
    \defgroup ARGON2 Algorithms - Argon2
    \defgroup ASCON Algorithms - Ascon
    \defgroup BLAKE2 Algorithms - BLAKE2
    \defgroup Camellia Algorithms - Camellia
    \defgroup ChaCha Algorithms - ChaCha
    \defgroup ChaCha20Poly1305 Algorithms - ChaCha20_Poly1305
    \defgroup CMAC Algorithm - CMAC
    \defgroup Crypto Callbacks - CryptoCb
    \defgroup Curve25519 Algorithms - Curve25519
    \defgroup Curve448 Algorithms - Curve448
    \defgroup DSA Algorithms - DSA
    \defgroup Diffie-Hellman Algorithms - Diffie-Hellman
    \defgroup ECC Algorithms - ECC
    \defgroup ED25519 Algorithms - ED25519
    \defgroup ED448 Algorithms - ED448
    \defgroup Falcon Algorithms - Falcon
    Falcon is a quantum-resistant lattice-based digital signature scheme
    (NTRU / fast Fourier sampling). It has not been standardized by NIST yet;
    because the algorithm is not yet standardized and its API name is subject
    to change, wolfCrypt gates it behind --enable-experimental, and the
    wc_falcon_* / falcon_key spelling is expected to follow the standardized
    name once it is final. Two parameter sets are supported, selected with
    wc_falcon_set_level(): level 1 (Falcon-512) and level 5 (Falcon-1024).
    See <wolfssl/wolfcrypt/falcon.h>.
    \defgroup HPKE Algorithms - HPKE (RFC 9180)
    HPKE (Hybrid Public Key Encryption) is a single-shot public key
    encryption scheme built from a KEM, a KDF and an AEAD. wolfCrypt
    implements the RFC 9180 base mode (no pre-shared key, no sender
    authentication) and is enabled with --enable-hpke; it is also pulled in
    by the TLS 1.3 Encrypted Client Hello (ECH) support, its main in-tree
    consumer. Supported ciphersuites are the DHKEM P-256/P-384/P-521 and
    X25519 KEMs, HKDF-SHA256/384/512 and AES-128-GCM / AES-256-GCM. An Hpke
    structure is bound to one ciphersuite triple with wc_HpkeInit(); a
    one-shot wc_HpkeSealBase() / wc_HpkeOpenBase() pair and a streaming
    context API (wc_HpkeInitSealContext() / wc_HpkeContextSealBase() and the
    matching open calls) are provided. See <wolfssl/wolfcrypt/hpke.h>.
    \defgroup ML_DSA Algorithms - ML-DSA (FIPS 204)
    ML-DSA (Module-Lattice-based Digital Signature Algorithm) is a
    quantum-resistant digital signature scheme standardized by NIST as
    FIPS 204. The pre-standardization name was Dilithium; legacy
    Dilithium type and macro names remain as aliases for unmigrated
    consumer code (see <wolfssl/wolfcrypt/dilithium.h>).

    ML-DSA defines three parameter sets identified by NIST security
    category: ML-DSA-44 (level 2), ML-DSA-65 (level 3) and ML-DSA-87
    (level 5). All three are supported by the same wc_MlDsaKey object;
    the parameter set is selected with wc_MlDsaKey_SetParams().

    \defgroup ML_KEM Algorithms - ML-KEM (FIPS 203)
    ML-KEM (Module-Lattice-based Key Encapsulation Mechanism) is a
    quantum-resistant key encapsulation mechanism standardized by NIST
    as FIPS 203. The pre-standardization name was Kyber; legacy Kyber
    type and macro names remain as aliases for unmigrated consumer
    code.

    ML-KEM defines three parameter sets: ML-KEM-512 (NIST level 1),
    ML-KEM-768 (level 3) and ML-KEM-1024 (level 5). The variant is
    selected when the key is initialized via wc_MlKemKey_Init() or
    wc_MlKemKey_New().

    \defgroup FRODO_KEM Algorithms - FrodoKEM
    FrodoKEM is a conservative, unstructured-lattice (plain LWE) key
    encapsulation mechanism. This is an experimental reference
    implementation following the ISO/CFRG (salted) FrodoKEM and the
    ephemeral eFrodoKEM (salt-less) variants. Three parameter sets are
    provided - FrodoKEM-640 (NIST level 1), FrodoKEM-976 (level 3) and
    FrodoKEM-1344 (level 5) - each with either SHAKE-128 or AES-128
    generation of the public matrix A. The variant is selected by the
    key type (a base parameter set optionally OR'd with FRODOKEM_AES
    and/or FRODOKEM_EPHEMERAL) when the key is initialized via
    wc_FrodoKemKey_Init() or wc_FrodoKemKey_New().

    \defgroup HQC_KEM Algorithms - HQC
    HQC (Hamming Quasi-Cyclic) is a code-based key encapsulation
    mechanism selected by NIST for standardization as a backup to ML-KEM.
    There is no NIST standard document for HQC yet, so this
    implementation is experimental: it follows the HQC specification v5.1
    and is byte-for-byte compatible with the reference implementation
    v5.1.0. Three parameter sets are provided - HQC-1 (NIST level 1),
    HQC-3 (level 3) and HQC-5 (level 5). The variant is selected when the
    key is initialized via wc_HqcKey_Init() or wc_HqcKey_New(). The API
    mirrors the ML-KEM API. With --enable-intelasm on x86_64, assembly
    using PCLMULQDQ, VPCLMULQDQ, AVX2, AVX-512 and GFNI is chosen at run
    time from the CPU's features.

    \defgroup SLH_DSA Algorithms - SLH-DSA (FIPS 205)
    SLH-DSA (Stateless Hash-based Digital Signature Algorithm) is a
    quantum-resistant signature scheme standardized by NIST as
    FIPS 205. It descends from the SPHINCS+ submission and is
    stateless: signing does not mutate the private key, so there is no
    key-state synchronization burden on the application.

    Twelve parameter sets are supported, formed by combining a hash
    family (SHAKE or SHA2), a security category (128/192/256) and a
    speed/size tradeoff (s = small signatures, f = fast signing). The
    parameter set is selected when the key is initialized via
    wc_SlhDsaKey_Init().

    \defgroup LMS Algorithms - LMS / HSS (RFC 8554)
    LMS (Leighton-Micali Signatures) and its multi-tree composition
    HSS (Hierarchical Signature System) are stateful hash-based
    signature schemes specified in RFC 8554 and NIST SP 800-208. Each
    signature consumes a one-time component of the private key, so the
    application MUST persist the private key state (via the read/write
    callbacks registered with wc_LmsKey_SetReadCb() and
    wc_LmsKey_SetWriteCb()) between signing operations. Reusing a
    one-time key destroys the security of the scheme.

    The number of signatures available from a key is bounded by the
    parameter set; check whether any remain with
    wc_LmsKey_SigsLeft().

    \defgroup XMSS Algorithms - XMSS / XMSS^MT (RFC 8391)
    XMSS (eXtended Merkle Signature Scheme) and its multi-tree variant
    XMSS^MT are stateful hash-based signature schemes specified in
    RFC 8391 and NIST SP 800-208. As with LMS, each signature consumes
    a one-time component of the private key, so the application MUST
    persist the private key state via the callbacks registered with
    wc_XmssKey_SetReadCb() and wc_XmssKey_SetWriteCb(). Reusing a
    one-time key destroys the security of the scheme.

    The number of signatures available from a key is bounded by the
    parameter set; check whether any remain with
    wc_XmssKey_SigsLeft().

    \defgroup ECCSI_Overview Overview of ECCSI
    ECCSI (Elliptic Curve-Based Certificateless Signatures for Identity-Based Encryption) is specified in RFC 6507 (https://tools.ietf.org/html/rfc6507).

    In Identity-Based cryptography, there is a Key Management Service that generates keys based on an identity for a client.
    The private key (SSK) and public key (PVT) are delivered to the signer and the public key (PVT) only delivered to the verifier on request.\n\n
    wolfCrypt offers the ability to:
      -# Create KMS keys,
      -# Generate signing key pairs,
      -# Validate signing key pairs,
      -# Sign messages and
      -# Verify messages.

    KMS:
      -# Initialize ECCSI Key: wc_InitEccsiKey()
      -# Make and save or load ECCSI Key:
        -# wc_MakeEccsiKey(), wc_ExportEccsiKey(), wc_ExportEccsiPublicKey() or
        -# wc_ImportEccsiKey()
      -# Wait for request:
        -# Receive signing ID from client.
        -# Generate signing key pair from ID: wc_MakeEccsiPair()
        -# Encode result:
          -# For signer, signing key pair: wc_EncodeEccsiPair()
        -# Send KPAK and result
      -# Free ECCSI Key: wc_FreeEccsiKey()

    Client, signer:
      -# Initialize ECCSI Key: wc_InitEccsiKey()
      -# (When signing pair not cached) Request KPAK and signing pair from KMS
        -# Send signing ID to KMS.
        -# Receive signing key pair from KMS.
        -# Load KMS Public Key: wc_ImportEccsiPublicKey()
        -# Decode signing key pair: wc_DecodeEccsiPair()
        -# Validate the key pair: wc_ValidateEccsiPair()
      -# (If not done above) Load KMS Public Key: wc_ImportEccsiPublicKey()
      -# (If not cached) Calculate hash of the ID and PVT: wc_HashEccsiId()
      -# For each message:
        -# Set Hash of Identity: wc_SetEccsiHash()
        -# Sign message: wc_SignEccsiHash()
        -# Send hash ID, message and signature to peer.
      -# Free ECCSI Key: wc_FreeEccsiKey()

    Client, verifier:
      -# Receive hash ID, message and signature from signer.
      -# Request KPAK (if not cached) and PVT (if not cached) for hash ID from KMS.
      -# Receive KPAK (if not cached) and PVT (if not cached) for hash ID from KMS.
      -# Initialize ECCSI Key: wc_InitEccsiKey()
      -# Load KMS Public Key: wc_ImportEccsiPublicKey()
      -# Decode PVT: wc_DecodeEccsiPvtFromSig()
      -# Calculate hash of the ID and PVT: wc_HashEccsiId()
      -# Set ECCSI key pair: wc_SetEccsiPair()
      -# Verify signature of message: wc_VerifyEccsiHash()
      -# Free ECCSI Key: wc_FreeEccsiKey()

    \defgroup ECCSI_Setup Setup ECCSI Key
    Operations for establinshing an ECCSI key.

    Initialize ECCSI Key before use (wc_InitEccsiKey()).\n
    Initialize ECCSI Key before use (wc_InitEccsiKey_ex()) for use with a curve other than P256.\n
    Either make a new key (wc_MakeEccsiKey()), import an existing key (wc_ImportEccsiKey()) or import existing private key (wc_ImportEccsiPrivateKey()) and public key (wc_ImportEccsiPublicKey()).\n
    Export the key (wc_ExportEccsiKey()) after making a new key for future use.\n
    Export the private key (wc_ExportEccsiPrivateKey()) after making a new key for future use.\n
    Export the public key (wc_ExportEccsiPublicKey()) from KMS to pass to client.\n
    Import the public key (wc_ImportEccsiPublicKey()) into client.\n
    Free the ECCSI Key (wc_FreeEccsiKey()) when finished.

    \defgroup ECCSI_Operations Operations for Signing and Verifying with ECCSI Key
    These operations are for signing and verifying with ECCSI keys.

    Make an ECCSI key pair (wc_MakeEccsiPair()) with the signer's ID for use when signing.\n
    Validate the ECCSI key pair (wc_ValidateEccsiPair()) with the signer's ID.\n
    Validate the ECCSI Public Validation Token (PVT) (wc_ValidateEccsiPvt()).\n
    Encode the ECCSI key pair (wc_EncodeEccsiPair()) for transfer to client.\n
    Encode the ECCSI SSK (wc_EncodeEccsiSsk()) for transfer to client.\n
    Encode the ECCSI PVT (wc_EncodeEccsiPvt()) for transfer to verifier.\n
    Decode the ECCSI key pair (wc_DecodeEccsiPair()) on client for signing.\n
    Decode the ECCSI SSK (wc_DecodeEccsiSsk()) on client for signing.\n
    Decode the ECCSI PVT (wc_DecodeEccsiPvt()) on client for signing.\n
    Decode the ECCSI PVT from the signature (wc_DecodeEccsiPvtFromSig()) on client for verifying.\n
    Calculate hash of the ID (wc_HashEccsiId()) for signing/verifying using ID and Public Validation Token (PVT).\n
    Sign (wc_SignEccsiHash()) a message with the hash of the ID and the Secret Signing Key (SSK) and Public Validation Token (PVT).\n
    Verify (wc_VerifyEccsiHash()) a message with the hash of the signer's ID.

    \defgroup ECJPAKE Algorithms - EC-JPAKE
    EC-JPAKE is a password authenticated key exchange specified in RFC 8236,
    using the Schnorr proofs of RFC 8235. wolfCrypt implements the profile of
    draft-cragie-tls-ecjpake-01, as used by Thread commissioning: P-256,
    SHA-256 and the TLS message encoding.

    Both sides make the same calls. Each side's output from a write call is
    the input to the matching read call on the other side:
      -# Initialize with the role and password: wc_EcJpakeInit()
      -# Exchange round one: wc_EcJpakeWriteRound1(), wc_EcJpakeReadRound1()
      -# Exchange round two: wc_EcJpakeWriteRound2(), wc_EcJpakeReadRound2()
      -# Derive the premaster secret: wc_EcJpakeDeriveSecret()
      -# Free: wc_EcJpakeFree()

    Calls made out of order return BAD_STATE_E.

    \warning No call reports that the passwords differ. In that case every call
    succeeds and the two sides derive different secrets. The application must
    confirm that both sides hold the same key, as the TLS Finished messages do,
    before trusting the peer.

    \defgroup SAKKE_Overview Overview of SAKKE Key
    SAKKE (Sakai-Kasahara Key Encryption) is specified in RFC 6508 (https://tools.ietf.org/html/rfc6508).

    SAKKE is used to transfer a secret to a peer using Identity Based cryptography.\n
    The Key Management Service (KMS) is responsible for issuing Receiver Secret %Keys (RSKs).
    Data up to (2^hashlen)^hashlen bytes of data can be transferred.\n
    The sender must know the identity of the receiver and the KMS Public Key.\n
    The receiver must have obtained a Receiver Secret Key (RSK) for the identity from a KMS in order to derive the secret.

    Setting an RNG on a SAKKE Key with wc_SetSakkeRng() is recommended for
    performance - it allows operations on secrets to be blinded.

    KMS:
      -# Initialize SAKKE Key: wc_InitSakkeKey()
      -# [Recommended] Set an RNG for blinding: wc_SetSakkeRng()
      -# Make and save or load SAKKE Key:
        -# wc_MakeSakkeKey(), wc_ExportSakkeKey(), wc_ExportSakkePublicKey() or
        -# wc_ImportSakkeKey()
      -# Wait for request:
        -# Make an RSK base on ID for the client: wc_MakeSakkeRsk_ex()
        -# Encode RSK for transfer to client: wc_EncodeSakkeRsk()
      -# Free SAKKE Key: wc_FreeSakkeKey()

    Key Exchange, Peer A:
      -# Initialize SAKKE Key: wc_InitSakkeKey()
      -# [Recommended] Set an RNG for blinding: wc_SetSakkeRng()
      -# Load KMS Public Key: wc_ImportSakkePublicKey()
      -# Generate a random SSV: wc_GenerateSakkeSSV()
      -# Set the identity of Peer B: wc_SetSakkeIdentity()
      -# Make an encapsulated SSV and auth data: wc_MakeSakkeEncapsulatedSSV()
      -# Send encapsulated data to Peer B
      -# Free SAKKE Key: wc_FreeSakkeKey()

    Key Exchange, Peer B:
      -# Receive encapsulated data.
      -# Initialize SAKKE Key: wc_InitSakkeKey()
      -# [Recommended] Set an RNG for blinding: wc_SetSakkeRng()
      -# Load KMS Public Key: wc_ImportSakkePublicKey()
      -# Decode RSK transferred from KMS or stored locally: wc_DecodeSakkeRsk()
      -# [Optional] Validate RSK before first use: wc_ValidateSakkeRsk()
      -# Set the identity: wc_SetSakkeIdentity()
      -# Set the RSK and, optionally precomputation table: wc_SetSakkeRsk()
      -# Derive SSV with auth data: wc_DeriveSakkeSSV()
      -# Free SAKKE Key: wc_FreeSakkeKey()

    Transfer secret, Peer A:
      -# Initialize SAKKE Key: wc_InitSakkeKey()
      -# [Recommended] Set an RNG for blinding: wc_SetSakkeRng()
      -# Load KMS Public Key: wc_ImportSakkePublicKey()
      -# Set the identity of Peer B: wc_SetSakkeIdentity()
      -# Make an encapsulation of the SSV and auth data: wc_MakeSakkeEncapsulatedSSV()
      -# Send encapsulated data to Peer B
      -# Free SAKKE Key: wc_FreeSakkeKey()

    Transfer secret, Peer B:
      -# Initialize SAKKE Key: wc_InitSakkeKey()
      -# [Recommended] Set an RNG for blinding: wc_SetSakkeRng()
      -# Load KMS Public Key: wc_ImportSakkePublicKey()
      -# Decode RSK transferred from KMS or stored locally: wc_DecodeSakkeRsk()
      -# [Optional] Validate RSK before first use: wc_ValidateSakkeRsk()
      -# Receive encapsulated data.
      -# Set the identity: wc_SetSakkeIdentity()
      -# Set the RSK and, optionally precomputation table: wc_SetSakkeRsk()
      -# Derive SSV and auth data: wc_DeriveSakkeSSV()
      -# Free SAKKE Key: wc_FreeSakkeKey()

    \defgroup SAKKE_Setup Setup SAKKE Key
    Operations for establishing a SAKKE key.

    Initialization SAKKE Key before use (wc_InitSakkeKey() or wc_InitSakkeKey_ex()).\n
    Either make a new key (wc_MakeSakkeKey()) or import an existing key (wc_ImportSakkeKey()).\n
    Export the key (wc_ExportSakkeKey()) after making a new key for future use.\n
    If only the private part of the KMS SAKKE Key is available, make the public key (wc_MakeSakkePublicKey()).\n
    Export the private key (wc_ExportSakkePrivateKey()) from KMS from storage.\n
    Import the private key (wc_ImportSakkePrivateKey()) into KMS from storage.\n
    Export the public key (wc_ExportSakkePublicKey()) from KMS to pass to client.\n
    Import the public key (wc_ImportSakkePublicKey()) into client.\n
    Set the identity to use (wc_SetSakkeIdentity()) into client.\n
    Free the SAKKE Key (wc_FreeSakkeKey()) when finished.

    \defgroup SAKKE_RSK Operations on/with SAKKE RSK
    These operations make, validate, encode and decode a Receiver Secret Key (RSK).

    An RSK is required to derive an SSV (see wc_DeriveSakkeSSV()).\n
    On the KMS, make an RSK (wc_MakeSakkeRsk_ex()) from the client's ID.\n
    On the client, validate the RSK (wc_ValidateSakkeRsk()) with the ID.\n
    Encode the RSK (wc_EncodeSakkeRsk()) to pass to client or for storage.\n
    Decode the RSK (wc_DecodeSakkeRsk()) on the client when needed.\n
    Import the RSK (wc_ImportSakkeRsk()) on the client when needed.\n
    Set the RSK and, optionally, a pre-computation table (wc_SetSakkeRsk()) on the client when needed.

    \defgroup SAKKE_Operations Operations using SAKKE Key
    These operations transfer a Shared Secret Value (SSV) from one client to another. The SSV may be randomly generated.

    Calculate the size of the authentication data (wc_GetSakkeAuthSize()) to determine where the SSV starts in a buffer.\n
    Make the intermediate point I (wc_MakeSakkePointI()) to speed making an encapsulated and deriving SSV.\n
    Get intermediate point I (wc_GetSakkePointI()) for storage.\n
    Set intermediate point I (wc_SetSakkePointI()) from storage.\n
    Generate a pre-computation table for intermediate point I (wc_GenerateSakkePointITable()) to further enhance performance. Store as necessary.\n
    Set the pre-computation table for intermediate point I (wc_SetSakkePointITable()) to further enhance performance.\n
    Clear the pre-computation table for intermediate point I (wc_ClearSakkePointITable()) to remove reference to external table pointer.\n
    Make an encapsulated SSV (wc_MakeSakkeEncapsulatedSSV()) to share with another client. Data in SSV is modified.\n
    Generate a random SSV (wc_GenerateSakkeSSV()) for key exchange.\n
    Derive the SSV, (wc_DeriveSakkeSSV()) on the recipient from the encapsulated SSV.

    \defgroup HMAC Algorithms - HMAC
    \defgroup MD2 Algorithms - MD2
    \defgroup MD4 Algorithms - MD4
    \defgroup MD5 Algorithms - MD5
    \defgroup PKCS7 Algorithms - PKCS7
    \defgroup TSP Time-Stamp Protocol (RFC 3161)
    \defgroup PKCS11 Algorithms - PKCS11
    \defgroup PKCS12 Algorithms - PKCS12
    PKCS #12 (RFC 7292) defines the PFX bundle format, a single password
    protected file that carries a private key together with its
    certificate and any CA certificates in the chain. It is the format
    behind the common .p12 and .pfx files. wolfCrypt support is enabled
    with --enable-pkcs12 or by defining HAVE_PKCS12, and also requires
    password based key derivation (--enable-pwdbased).

    A bundle is read by allocating a WC_PKCS12 structure
    (wc_PKCS12_new() or wc_PKCS12_new_ex()), decoding the DER into it
    (wc_d2i_PKCS12() or wc_d2i_PKCS12_fp()), then verifying the MAC and
    decrypting the contents with wc_PKCS12_parse(), which returns the
    DER private key, the certificate, and optionally the CA chain.\n
    A bundle is written by building the structure with
    wc_PKCS12_create() and encoding it with wc_i2d_PKCS12().\n
    See <wolfssl/wolfcrypt/pkcs12.h>.
    \defgroup Password Algorithms - Password Based
    \defgroup Poly1305 Algorithms - Poly1305
    \defgroup PUF Algorithms - PUF
    \defgroup RIPEMD Algorithms - RIPEMD
    \defgroup RSA Algorithms - RSA
    \defgroup SHA Algorithms - SHA 128/224/256/384/512
    \defgroup SHE Algorithms - SHE
    \defgroup SipHash Algorithm - SipHash
    \defgroup SrtpKdf Algorithm - SRTP KDF
    \defgroup SRP Algorithms - SRP

    \defgroup ASN ASN.1
    \defgroup Base_Encoding Base Encoding
    \defgroup CertManager CertManager API
    \defgroup Compression Compression
    \defgroup DSP Hexagon DSP Offload
    \defgroup Error Error Reporting
    \defgroup IoTSafe IoT-Safe Module
    IoT-Safe (IoT-SIM Applet For Secure End-2-End Communication) is a technology that leverage the SIM as robust,
    scalable and standardized hardware Root of Trust to protect data communication.

    IoT-Safe SSL sessions use the SIM as Hardware Security Module, offloading all the crypto public
    key operations and reducing the attack surface by restricting access to certificate and keys
    to the SIM.

    IoT-Safe support can be enabled on an existing WOLFSSL_CTX context, using wolfSSL_CTX_iotsafe_enable().\n
    Session created within the context can set the parameters for IoT-Safe key and files usage, and enable
    the public keys callback, with wolfSSL_iotsafe_on().

    If compiled in, the module supports IoT-Safe random number generator as source of entropy for wolfCrypt.

    \defgroup PSA Platform Security Architecture (PSA) API
    \defgroup Keys Key and Cert Conversion
    \defgroup Logging Logging
    \defgroup OCSP OCSP API
    \defgroup Math Math API
    \defgroup Memory Memory Handling
    \defgroup Atomic Atomic Operations
    \defgroup Mutex Mutexes
    \defgroup RwLock Read/Write Locks
    \defgroup Threading Threads and Condition Variables
    \defgroup String String Functions
    \defgroup File File System Helpers
    \defgroup Random Random Number Generation
    Makes the unguessable numbers used for keys and other secrets.  It
    takes a little true randomness from an entropy source and stretches
    it into as much output as you ask for.

    When that source is wolfEntropy, see \ref wolfEntropy.

    \defgroup wolfEntropy Entropy Source - wolfEntropy (MemUse)
    Randomness has to start somewhere.  wolfEntropy gets it by timing
    memory reads: each one takes a slightly different, unpredictable
    amount of time, and those tiny differences are the raw material.
    It watches its own output and returns an error rather than hand
    back randomness that looks broken.

    Turn it on with --enable-wolfEntropy.  Most code never calls these
    functions; the random number generator (\ref Random) does it for
    you.
    \defgroup Signature Signature API
    \defgroup openSSL OpenSSL API
    \defgroup wolfCrypt wolfCrypt Init and Cleanup
    \defgroup TLS wolfSSL Initialization/Shutdown
    \defgroup CertsKeys wolfSSL Certificates and Keys
    \defgroup Setup wolfSSL Context and Session Set Up
    \defgroup IO wolfSSL Connection, Session, and I/O
    \defgroup Debug wolfSSL Error Handling and Reporting
    \defgroup QUIC wolfSSL QUIC Support
    \defgroup STM32 STM32 Hardware Crypto Port
*/
