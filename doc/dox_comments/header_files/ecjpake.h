/*!
    \ingroup ECJPAKE

    \brief Initializes an EC-JPAKE context with a role and a shared secret.
    Call wc_EcJpakeFree() when finished with the context. Nothing needs to be
    freed when this function fails.

    Build with ECC_TIMING_RESISTANT, which configure and CMake define by
    default, so that operations on the password and private keys resist timing
    attacks. Heap math (USE_INTEGER_HEAP_MATH) does not resist them.

    \return 0 On success.
    \return BAD_FUNC_ARG jp or secret is NULL, secretSz is 0, or role is not
    WC_ECJPAKE_CLIENT or WC_ECJPAKE_SERVER.
    \return ECC_CURVE_OID_E curveId is not ECC_SECP256R1.
    \return ECC_OUT_OF_RANGE_E The secret is zero modulo the order of the curve.
    \return MEMORY_E Dynamic memory allocation failed.

    \param jp Context to initialize.
    \param role WC_ECJPAKE_CLIENT or WC_ECJPAKE_SERVER. The peer uses the other.
    \param curveId Curve to use. Only ECC_SECP256R1 is supported.
    \param secret Password shared with the peer. Used as a big-endian number.
    \param secretSz Size of the password in bytes. Any size is accepted, and
    the time this function takes depends on it.
    \param heap Heap hint for dynamic memory allocation. May be NULL.
    \param devId Crypto callback device to use for hashing, or INVALID_DEVID.
    The elliptic curve operations do not use it.

    _Example_
    \code
    EcJpake jp;
    const byte password[] = { 's', 'e', 'c', 'r', 'e', 't' };
    int ret;

    ret = wc_EcJpakeInit(&jp, WC_ECJPAKE_CLIENT, ECC_SECP256R1, password,
                         sizeof(password), NULL, INVALID_DEVID);
    if (ret != 0) {
        // handle error
    }
    \endcode

    \sa wc_EcJpakeFree
    \sa wc_EcJpakeWriteRound1
*/
int wc_EcJpakeInit(EcJpake* jp, int role, int curveId, const byte* secret,
                   word32 secretSz, void* heap, int devId);

/*!
    \ingroup ECJPAKE

    \brief Zeroizes the secrets in an EC-JPAKE context and frees its memory.

    \param jp Context to free. May be NULL.

    _Example_
    \code
    wc_EcJpakeFree(&jp);
    \endcode

    \sa wc_EcJpakeInit
*/
void wc_EcJpakeFree(EcJpake* jp);

/*!
    \ingroup ECJPAKE

    \brief Generates the round one keys and writes the round one message, which
    the TLS draft calls ECJPAKEKeyKPPairList.

    \return 0 On success.
    \return BAD_FUNC_ARG A pointer argument is NULL.
    \return BAD_STATE_E Round one keys were already generated.
    \return BUFFER_E out is smaller than WC_ECJPAKE_ROUND1_SZ bytes.

    \param jp Initialized context.
    \param rng Initialized random number generator.
    \param out Buffer for the message.
    \param outSz On input, the size of out. On success, the number of
    bytes written.

    _Example_
    \code
    byte msg[WC_ECJPAKE_ROUND1_SZ];
    word32 msgSz = sizeof(msg);

    ret = wc_EcJpakeWriteRound1(&jp, &rng, msg, &msgSz);
    if (ret == 0) {
        // send msgSz bytes of msg to the peer
    }
    \endcode

    \sa wc_EcJpakeReadRound1
    \sa wc_EcJpakeWriteRound2
*/
int wc_EcJpakeWriteRound1(EcJpake* jp, WC_RNG* rng, byte* out, word32* outSz);

/*!
    \ingroup ECJPAKE

    \brief Reads the peer's round one message and verifies its proofs. May be
    called before or after wc_EcJpakeWriteRound1(). Abort the exchange when
    this function fails.

    \return 0 On success.
    \return BAD_FUNC_ARG A pointer argument is NULL.
    \return BAD_STATE_E Round one was already read.
    \return BUFFER_E The message is truncated or has trailing data.
    \return ECC_BAD_ARG_E A point is not in uncompressed format.
    \return IS_POINT_E A point is not on the curve.
    \return ECC_OUT_OF_RANGE_E A value in the message is out of range.
    \return SIG_VERIFY_E A proof did not verify.

    \param jp Initialized context.
    \param in Message received from the peer.
    \param inSz Size of the message in bytes.

    _Example_
    \code
    // msg holds the msgSz bytes received from the peer
    ret = wc_EcJpakeReadRound1(&jp, msg, msgSz);
    if (ret != 0) {
        // abort the exchange
    }
    \endcode

    \sa wc_EcJpakeWriteRound1
    \sa wc_EcJpakeReadRound2
*/
int wc_EcJpakeReadRound1(EcJpake* jp, const byte* in, word32 inSz);

/*!
    \ingroup ECJPAKE

    \brief Writes the round two message. A server's message starts with the
    ECParameters structure naming the curve, so it is WC_ECJPAKE_ROUND2_SZ
    bytes. A client's message is WC_ECJPAKE_KKP_SZ bytes.

    \return 0 On success.
    \return BAD_FUNC_ARG A pointer argument is NULL.
    \return BAD_STATE_E Round one has not been both written and read.
    \return BUFFER_E out is too small for the message.
    \return ECC_INF_E The round one keys sum to the point at infinity.

    \param jp Context that has completed round one.
    \param rng Initialized random number generator.
    \param out Buffer for the message.
    \param outSz On input, the size of out. On success, the number of
    bytes written.

    _Example_
    \code
    byte msg[WC_ECJPAKE_ROUND2_SZ];
    word32 msgSz = sizeof(msg);

    ret = wc_EcJpakeWriteRound2(&jp, &rng, msg, &msgSz);
    if (ret == 0) {
        // send msgSz bytes of msg to the peer
    }
    \endcode

    \sa wc_EcJpakeReadRound2
    \sa wc_EcJpakeWriteRound1
*/
int wc_EcJpakeWriteRound2(EcJpake* jp, WC_RNG* rng, byte* out, word32* outSz);

/*!
    \ingroup ECJPAKE

    \brief Reads the peer's round two message and verifies its proof. Success
    does not show that the peer knows the password. Abort the exchange when
    this function fails.

    \return 0 On success.
    \return BAD_FUNC_ARG A pointer argument is NULL.
    \return BAD_STATE_E Round one has not been both written and read, or round
    two was already read.
    \return ECC_CURVE_OID_E The server named a curve other than P-256.
    \return ECC_INF_E The round one keys sum to the point at infinity.
    \return BUFFER_E The message is truncated or has trailing data.
    \return ECC_BAD_ARG_E A point is not in uncompressed format.
    \return IS_POINT_E A point is not on the curve.
    \return ECC_OUT_OF_RANGE_E A value in the message is out of range.
    \return SIG_VERIFY_E A proof did not verify.

    \param jp Context that has completed round one.
    \param in Message received from the peer.
    \param inSz Size of the message in bytes.

    _Example_
    \code
    // msg holds the msgSz bytes received from the peer
    ret = wc_EcJpakeReadRound2(&jp, msg, msgSz);
    if (ret != 0) {
        // abort the exchange
    }
    \endcode

    \sa wc_EcJpakeWriteRound2
    \sa wc_EcJpakeDeriveSecret
*/
int wc_EcJpakeReadRound2(EcJpake* jp, const byte* in, word32 inSz);

/*!
    \ingroup ECJPAKE

    \brief Derives the premaster secret, which is the SHA-256 hash of the x
    ordinate of the shared point. Pass it to a key derivation function, such as
    the TLS PRF, rather than using it as a key.

    \warning The two sides derive different secrets when their passwords differ,
    and no error is returned. Confirm that both sides hold the same key before
    trusting the peer.

    \return 0 On success.
    \return BAD_FUNC_ARG A pointer argument is NULL.
    \return BAD_STATE_E Round two has not been read.
    \return BUFFER_E out is smaller than WC_ECJPAKE_SECRET_SZ bytes.
    \return ECC_INF_E The shared point is the point at infinity.

    \param jp Context that has read round two.
    \param rng Initialized random number generator.
    \param out Buffer for the premaster secret.
    \param outSz On input, the size of out. On success, the number of
    bytes written.

    _Example_
    \code
    byte pms[WC_ECJPAKE_SECRET_SZ];
    word32 pmsSz = sizeof(pms);

    ret = wc_EcJpakeDeriveSecret(&jp, &rng, pms, &pmsSz);
    if (ret == 0) {
        // derive keys from pms, then confirm them with the peer
    }
    \endcode

    \sa wc_EcJpakeReadRound2
    \sa wc_EcJpakeFree
*/
int wc_EcJpakeDeriveSecret(EcJpake* jp, WC_RNG* rng, byte* out,
                           word32* outSz);
