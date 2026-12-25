/*!
    \ingroup HQC_KEM

    \brief 新しいHqcKeyをヒープ上に確保して初期化します。返されたポインタはwc_HqcKey_Delete()で解放しなければなりません。

    HQCは実験的な実装です。NISTの標準文書はまだ公開されていません。typeパラメータでパラメータセットを選択します。WC_HQC_1(NISTレベル1)、WC_HQC_3(レベル3)、WC_HQC_5(レベル5)のいずれかです。

    \return 成功した場合、新しく確保されたHqcKeyへのポインタを返します。
    \return NULL メモリ確保に失敗した場合、typeが無効またはビルド時に無効化されている場合、または初期化に失敗した場合(wc_HqcKey_Init()を参照)に返されます。

    \param [in] type HQCのパラメータセット。WC_HQC_1、WC_HQC_3、WC_HQC_5のいずれか。
    \param [in] heap 動的メモリ確保に使用するヒープヒント。NULLでも構いません。
    \param [in] devId デバイス識別子。INVALID_DEVIDを使用します。

    _Example_
    \code
    HqcKey* key = wc_HqcKey_New(WC_HQC_1, NULL, INVALID_DEVID);
    if (key == NULL) {
        // メモリ確保に失敗
    }
    // ... 鍵を使用 ...
    wc_HqcKey_Delete(key, &key);
    \endcode

    \sa wc_HqcKey_Delete
    \sa wc_HqcKey_Init
*/
HqcKey* wc_HqcKey_New(int type, void* heap, int devId);

/*!
    \ingroup HQC_KEM

    \brief wc_HqcKey_New()が返したヒープ上のHqcKeyをゼロクリアして解放します。key_pがNULLでない場合は、key_pを介して呼び出し側のポインタ変数にNULLが設定されます。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyがNULLの場合に返されます。

    \param [in,out] key 解放するHqcKey。
    \param [in,out] key_p 呼び出し側のポインタ変数のアドレス(省略可)。NULLでない場合、NULLが設定されます。

    \sa wc_HqcKey_New
*/
int wc_HqcKey_Delete(HqcKey* key, HqcKey** key_p);

/*!
    \ingroup HQC_KEM

    \brief 指定されたパラメータセットでHqcKeyオブジェクトを初期化します。鍵に対する他のすべての操作の前に呼び出さなければなりません。リソースはwc_HqcKey_Free()で解放します。

    x86_64アセンブリ(--enable-intelasm)またはAArch64アセンブリ(--enable-armasm)を使用する場合、各操作はその時点のCPU機能フラグに基づき、CPUがサポートする最も高速なコードを使用します。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyがNULLの場合、またはtypeが有効なパラメータセットでない場合に返されます。
    \return NOT_COMPILED_IN パラメータセットがビルド時に無効化されている場合に返されます。
    \return その他の負の値 SHAKE256オブジェクトの初期化に失敗した場合に返されます。

    \param [out] key 初期化するHqcKeyオブジェクト。
    \param [in] type HQCのパラメータセット。WC_HQC_1、WC_HQC_3、WC_HQC_5のいずれか。
    \param [in] heap 動的メモリ確保に使用するヒープヒント。NULLでも構いません。
    \param [in] devId デバイス識別子。INVALID_DEVIDを使用します。

    _Example_
    \code
    HqcKey key;
    int ret = wc_HqcKey_Init(&key, WC_HQC_3, NULL, INVALID_DEVID);
    if (ret == 0) {
        // ... 鍵を使用 ...
        wc_HqcKey_Free(&key);
    }
    \endcode

    \sa wc_HqcKey_Free
*/
int wc_HqcKey_Init(HqcKey* key, int type, void* heap, int devId);

/*!
    \ingroup HQC_KEM

    \brief HqcKeyが保持するリソースを解放し、秘密情報をゼロクリアします。オブジェクト自体は解放されません。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyがNULLの場合に返されます。

    \param [in,out] key 解放するHqcKeyオブジェクト。

    \sa wc_HqcKey_Init
*/
int wc_HqcKey_Free(HqcKey* key);

/*!
    \ingroup HQC_KEM

    \brief 乱数生成器を使用して新しいHQC鍵ペアを生成します。KEMマスターシードとして32バイトの乱数を取得します。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはrngがNULLの場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。
    \return MEMORY_E 動的メモリ確保に失敗した場合に返されます。
    \return その他の負の値 乱数生成またはハッシュ処理に失敗した場合に返されます。

    \param [in,out] key 初期化済みのHqcKeyオブジェクト。
    \param [in] rng 初期化済みの乱数生成器。

    _Example_
    \code
    HqcKey key;
    WC_RNG rng;
    wc_InitRng(&rng);
    wc_HqcKey_Init(&key, WC_HQC_1, NULL, INVALID_DEVID);
    if (wc_HqcKey_MakeKey(&key, &rng) != 0) {
        // 鍵生成に失敗
    }
    \endcode

    \sa wc_HqcKey_MakeKeyWithRandom
*/
int wc_HqcKey_MakeKey(HqcKey* key, WC_RNG* rng);

/*!
    \ingroup HQC_KEM

    \brief 与えられた乱数から決定的にHQC鍵ペアを生成します。乱数は32バイトのKEMマスターシード(seed_kem)であり、これはエンコードされた秘密鍵でもあります。既知解テストでの使用を想定しています。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはrandがNULLの場合に返されます。
    \return BUFFER_E lenがWC_HQC_MAKEKEY_RAND_SZでない場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。
    \return MEMORY_E 動的メモリ確保に失敗した場合に返されます。
    \return その他の負の値 ハッシュ処理に失敗した場合に返されます。

    \param [in,out] key 初期化済みのHqcKeyオブジェクト。
    \param [in] rand 乱数。KEMマスターシード。
    \param [in] len randのバイト単位の長さ。WC_HQC_MAKEKEY_RAND_SZ。

    \sa wc_HqcKey_MakeKey
*/
int wc_HqcKey_MakeKeyWithRandom(HqcKey* key, const unsigned char* rand,
    int len);

/*!
    \ingroup HQC_KEM

    \brief 鍵のパラメータセットにおける暗号文のサイズをバイト単位で取得します。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはlenがNULLの場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。

    \param [in] key 初期化済みのHqcKeyオブジェクト。
    \param [out] len 暗号文のサイズ(バイト単位)。

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_CipherTextSize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief 共有秘密のサイズをバイト単位で取得します。WC_HQC_SS_SZです。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはlenがNULLの場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。

    \param [in] key 初期化済みのHqcKeyオブジェクト。
    \param [out] len 共有秘密のサイズ(バイト単位)。

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_SharedSecretSize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief 鍵オブジェクトが保持する公開鍵に対して、新しい共有秘密をカプセル化します。メッセージとソルトには乱数生成器を使用します。

    鍵オブジェクトは変更されます。鍵のSHAKE256オブジェクトが使用され、WOLFSSL_HQC_LAZY_HEKを指定した場合は最初の使用時にH(ek)が格納されます。同じ鍵オブジェクトを、ロックなしで複数のスレッドから同時に使用しないでください。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG key、ct、ss、rngのいずれかがNULLの場合に返されます。
    \return BAD_STATE_E 公開鍵が設定されていない場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。
    \return MEMORY_E 動的メモリ確保に失敗した場合に返されます。
    \return その他の負の値 乱数生成またはハッシュ処理に失敗した場合に返されます。

    \param [in,out] key 公開鍵が設定されたHqcKeyオブジェクト。
    \param [out] ct 暗号文を格納するバッファ。サイズはwc_HqcKey_CipherTextSize()で取得します。
    \param [out] ss 共有秘密を格納するバッファ。WC_HQC_SS_SZバイト。
    \param [in] rng 初期化済みの乱数生成器。

    _Example_
    \code
    byte ct[WC_HQC_1_CIPHER_TEXT_SIZE];
    byte ss[WC_HQC_SS_SZ];
    // pubは相手の公開鍵を保持
    if (wc_HqcKey_Encapsulate(&pub, ct, ss, &rng) != 0) {
        // カプセル化に失敗
    }
    \endcode

    \sa wc_HqcKey_Decapsulate
    \sa wc_HqcKey_EncapsulateWithRandom
*/
int wc_HqcKey_Encapsulate(HqcKey* key, unsigned char* ct, unsigned char* ss,
    WC_RNG* rng);

/*!
    \ingroup HQC_KEM

    \brief 与えられた乱数を使用して決定的に共有秘密をカプセル化します。乱数はメッセージm(kバイト)とそれに続くソルト(WC_HQC_SALT_SZバイト)です。長さはWC_HQC_1_ENC_RAND_SZ、WC_HQC_3_ENC_RAND_SZ、WC_HQC_5_ENC_RAND_SZです。既知解テストでの使用を想定しています。

    鍵オブジェクトは変更されます。鍵のSHAKE256オブジェクトが使用され、WOLFSSL_HQC_LAZY_HEKを指定した場合は最初の使用時にH(ek)が格納されます。同じ鍵オブジェクトを、ロックなしで複数のスレッドから同時に使用しないでください。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG key、ct、ss、randのいずれかがNULLの場合に返されます。
    \return BUFFER_E lenが必要な長さでない場合に返されます。
    \return BAD_STATE_E 公開鍵が設定されていない場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。
    \return MEMORY_E 動的メモリ確保に失敗した場合に返されます。
    \return その他の負の値 ハッシュ処理に失敗した場合に返されます。

    \param [in,out] key 公開鍵が設定されたHqcKeyオブジェクト。
    \param [out] ct 暗号文を格納するバッファ。
    \param [out] ss 共有秘密を格納するバッファ。WC_HQC_SS_SZバイト。
    \param [in] rand 乱数。m || salt。
    \param [in] len randのバイト単位の長さ。

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_EncapsulateWithRandom(HqcKey* key, unsigned char* ct,
    unsigned char* ss, const unsigned char* rand, int len);

/*!
    \ingroup HQC_KEM

    \brief 鍵オブジェクトが保持する秘密鍵を使用して暗号文のカプセル化を解除します。不正な暗号文はエラーとして報告されません。暗黙的拒否により、代わりに擬似乱数の共有秘密が生成されます。処理は暗号文の正当性に対して一定時間で実行されます。

    鍵オブジェクトは変更されます。鍵のSHAKE256オブジェクトが使用され、WOLFSSL_HQC_LAZY_HEKを指定した場合は最初の使用時にH(ek)が格納されます。同じ鍵オブジェクトを、ロックなしで複数のスレッドから同時に使用しないでください。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG key、ss、ctのいずれかがNULLの場合に返されます。
    \return BUFFER_E lenが暗号文のサイズでない場合に返されます。
    \return BAD_STATE_E 秘密鍵が設定されていない場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。
    \return MEMORY_E 動的メモリ確保に失敗した場合に返されます。
    \return その他の負の値 ハッシュ処理に失敗した場合に返されます。

    \param [in,out] key 秘密鍵が設定されたHqcKeyオブジェクト。
    \param [out] ss 共有秘密を格納するバッファ。WC_HQC_SS_SZバイト。
    \param [in] ct 暗号文。
    \param [in] len ctのバイト単位の長さ。

    _Example_
    \code
    byte ss[WC_HQC_SS_SZ];
    if (wc_HqcKey_Decapsulate(&key, ss, ct, sizeof(ct)) != 0) {
        // カプセル化解除に失敗
    }
    \endcode

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_Decapsulate(HqcKey* key, unsigned char* ss,
    const unsigned char* ct, word32 len);

/*!
    \ingroup HQC_KEM

    \brief エンコードされた秘密鍵を鍵オブジェクトにデコードします。秘密鍵は32バイトのKEMマスターシードです。公開鍵とすべての導出値はこのシードから再生成されるため、デコード後に公開鍵をエンコードできます。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはinがNULLの場合に返されます。
    \return BUFFER_E lenが秘密鍵のサイズでない場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。
    \return MEMORY_E 動的メモリ確保に失敗した場合に返されます。
    \return その他の負の値 ハッシュ処理に失敗した場合に返されます。

    \param [in,out] key 初期化済みのHqcKeyオブジェクト。
    \param [in] in エンコードされた秘密鍵。
    \param [in] len inのバイト単位の長さ。WC_HQC_SEED_SZ。

    \sa wc_HqcKey_EncodePrivateKey
*/
int wc_HqcKey_DecodePrivateKey(HqcKey* key, const unsigned char* in,
    word32 len);

/*!
    \ingroup HQC_KEM

    \brief エンコードされた公開鍵(seed_ek || s)を鍵オブジェクトにデコードします。sのn以上のビットは0でなければなりません。鍵オブジェクトにある秘密鍵は削除されます。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはinがNULLの場合に返されます。
    \return BUFFER_E lenが公開鍵のサイズでない場合に返されます。
    \return PUBLIC_KEY_E sのn以上のビットがセットされている場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。
    \return その他の負の値 ハッシュ処理に失敗した場合に返されます。

    \param [in,out] key 初期化済みのHqcKeyオブジェクト。
    \param [in] in エンコードされた公開鍵。
    \param [in] len inのバイト単位の長さ。

    \sa wc_HqcKey_EncodePublicKey
*/
int wc_HqcKey_DecodePublicKey(HqcKey* key, const unsigned char* in,
    word32 len);

/*!
    \ingroup HQC_KEM

    \brief エンコードされた秘密鍵のサイズをバイト単位で取得します。WC_HQC_SEED_SZです。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはlenがNULLの場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。

    \param [in] key 初期化済みのHqcKeyオブジェクト。
    \param [out] len 秘密鍵のサイズ(バイト単位)。

    \sa wc_HqcKey_EncodePrivateKey
*/
int wc_HqcKey_PrivateKeySize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief 鍵のパラメータセットにおけるエンコードされた公開鍵のサイズをバイト単位で取得します。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはlenがNULLの場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。

    \param [in] key 初期化済みのHqcKeyオブジェクト。
    \param [out] len 公開鍵のサイズ(バイト単位)。

    \sa wc_HqcKey_EncodePublicKey
*/
int wc_HqcKey_PublicKeySize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief 秘密鍵をエンコードします。32バイトのKEMマスターシードです。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはoutがNULLの場合に返されます。
    \return BAD_STATE_E 秘密鍵が設定されていない場合に返されます。
    \return BUFFER_E lenが秘密鍵のサイズでない場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。

    \param [in] key 秘密鍵が設定されたHqcKeyオブジェクト。
    \param [out] out エンコードされた秘密鍵を格納するバッファ。
    \param [in] len outのバイト単位の長さ。WC_HQC_SEED_SZ。

    \sa wc_HqcKey_DecodePrivateKey
*/
int wc_HqcKey_EncodePrivateKey(HqcKey* key, unsigned char* out, word32 len);

/*!
    \ingroup HQC_KEM

    \brief 公開鍵をエンコードします。seed_ek || sです。

    \return 0 成功した場合に返されます。
    \return BAD_FUNC_ARG keyまたはoutがNULLの場合に返されます。
    \return BAD_STATE_E 公開鍵が設定されていない場合に返されます。
    \return BUFFER_E lenが公開鍵のサイズでない場合に返されます。
    \return NOT_COMPILED_IN 鍵の種類がサポートされていない場合に返されます。

    \param [in] key 公開鍵が設定されたHqcKeyオブジェクト。
    \param [out] out エンコードされた公開鍵を格納するバッファ。
    \param [in] len outのバイト単位の長さ。

    \sa wc_HqcKey_DecodePublicKey
*/
int wc_HqcKey_EncodePublicKey(HqcKey* key, unsigned char* out, word32 len);
