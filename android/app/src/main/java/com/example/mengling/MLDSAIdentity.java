package com.example.mengling;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** 管理 ML-DSA-65 密钥。软件签名需用户同意，私钥由硬件密钥加密，签名时在应用进程内解密。 */
public final class MLDSAIdentity {

  private static final String PREFS = "mengling_identity_mldsa65_v3";
  private static final String SETTINGS_PREFS = "mengling_client_settings";
  private static final String ALLOW_SOFTWARE_FALLBACK = "allow_mldsa_software_v3";

  private static final String AES_ALIAS = "mengling.identity.mldsa65.aesgcm.v3";
  private static final String NATIVE_ALIAS = "mengling.identity.mldsa65.native.v3";

  private static final String PUBLIC_KEY = "public_key";
  private static final String PRIVATE_CIPHERTEXT = "private_ciphertext";
  private static final String PRIVATE_IV = "private_iv";
  private static final String NATIVE_PUBLIC_KEY = "native_public_key";

  private static final int PUBLIC_KEY_LENGTH = 1952;
  private static final int SIGNATURE_LENGTH = 3309;
  private static final int GCM_TAG_BITS = 128;
  private static final int MAX_MESSAGE_LENGTH = 65536;

  private static final Object LOCK = new Object();
  private static final Provider PQC_PROVIDER = new BouncyCastleProvider();

  private final Context context;
  private final String deviceId;
  private final byte[] publicKey;

  private MLDSAIdentity(Context context, String deviceId, byte[] publicKey) {
    this.context = context.getApplicationContext();
    this.deviceId = deviceId;
    this.publicKey = publicKey.clone();
  }

  public static final class SoftwareFallbackConsentRequiredException extends Exception {
    public SoftwareFallbackConsentRequiredException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  public static boolean isSoftwareFallbackEnabled(Context context) {
    return context
        .getApplicationContext()
        .getSharedPreferences(SETTINGS_PREFS, Context.MODE_PRIVATE)
        .getBoolean(ALLOW_SOFTWARE_FALLBACK, false);
  }

  /** Call only after the user explicitly accepts the software-signing warning. */
  public static boolean setSoftwareFallbackEnabled(Context context, boolean enabled) {
    synchronized (LOCK) {
      return context
          .getApplicationContext()
          .getSharedPreferences(SETTINGS_PREFS, Context.MODE_PRIVATE)
          .edit()
          .putBoolean(ALLOW_SOFTWARE_FALLBACK, enabled)
          .commit();
    }
  }

  static MLDSAIdentity loadOrCreate(Context context, final String deviceId, boolean mayCreate)
      throws Exception {
    if (context == null) throw new IllegalArgumentException("Context 不能为空");
    if (deviceId == null || deviceId.length() != 32)
      throw new IllegalArgumentException("device_id 格式无效");
    if (Build.VERSION.SDK_INT < 23)
      throw new IllegalStateException("Android Keystore AES-GCM 至少需要 Android 6.0");

    synchronized (LOCK) {
      Context app = context.getApplicationContext();
      final SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
      KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
      ks.load(null);

      boolean hasNative = ks.containsAlias(NATIVE_ALIAS);
      boolean hasNativeMetadata = prefs.contains(NATIVE_PUBLIC_KEY);
      boolean hasSoftware = ks.containsAlias(AES_ALIAS);
      boolean hasSoftwareMetadata =
          prefs.contains(PUBLIC_KEY)
              || prefs.contains(PRIVATE_CIPHERTEXT)
              || prefs.contains(PRIVATE_IV);

      if (hasNative != hasNativeMetadata) {
        throw new IllegalStateException("ML-DSA 原生硬件密钥与公钥元数据不完整，拒绝自动重建");
      }
      if (hasNative && (hasSoftware || hasSoftwareMetadata)) {
        throw new IllegalStateException("检测到原生与软件 ML-DSA 身份并存，拒绝自动选择或迁移");
      }
      if (hasNative) {
        throw new IllegalStateException("v3 身份存储类型不匹配");
      }

      // Preserve an existing software identity and its public key. Do not
      // silently replace it with a newly generated native key: that would
      // change the device identity registered at the server.
      if (hasSoftware || hasSoftwareMetadata) {
        if (!hasSoftware || !hasSoftwareMetadata) {
          throw new IllegalStateException("ML-DSA 软件密钥与加密元数据不完整，拒绝自动重建");
        }
        requireSoftwareConsent(app);
        final byte[] rawPublic = fromHex(prefs.getString(PUBLIC_KEY, ""));
        if (rawPublic.length != PUBLIC_KEY_LENGTH) {
          clear(rawPublic);
          throw new IllegalStateException("ML-DSA-65 本地公钥长度异常");
        }
        runOnEphemeralThread(
            new Callable<Void>() {
              @Override
              public Void call() throws Exception {
                verifyStoredSoftwareIdentity(deviceId, prefs, rawPublic);
                return null;
              }
            });
        MLDSAIdentity identity = new MLDSAIdentity(app, deviceId, rawPublic);
        clear(rawPublic);
        return identity;
      }

      if (!mayCreate) throw new IllegalStateException("已绑定的 ML-DSA 身份缺失，拒绝重建");
      // v3 uses the approved software signer only after explicit consent.
      requireSoftwareConsent(app);
      final byte[] rawPublic =
          runOnEphemeralThread(
              new Callable<byte[]>() {
                @Override
                public byte[] call() throws Exception {
                  return createSoftwareIdentity(deviceId, prefs);
                }
              });
      MLDSAIdentity identity = new MLDSAIdentity(app, deviceId, rawPublic);
      clear(rawPublic);
      return identity;
    }
  }

  private static void requireSoftwareConsent(Context context)
      throws SoftwareFallbackConsentRequiredException {
    if (!isSoftwareFallbackEnabled(context))
      throw new SoftwareFallbackConsentRequiredException("尚未授权软件 ML-DSA-65 签名", null);
  }

  private static byte[] createSoftwareIdentity(String deviceId, SharedPreferences prefs)
      throws Exception {
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);
    KeyPairGenerator generator = KeyPairGenerator.getInstance("MLDSA", PQC_PROVIDER);
    generator.initialize(MLDSAParameterSpec.ml_dsa_65);
    KeyPair pair = generator.generateKeyPair();
    byte[] rawPublic = extractRawPublic(pair.getPublic());
    byte[] privateEncoded = pair.getPrivate().getEncoded();
    byte[][] encrypted = null;
    byte[] selfCheckMessage = null;
    byte[] selfCheckSignature = null;
    boolean saved = false;
    try {
      if (rawPublic.length != PUBLIC_KEY_LENGTH
          || privateEncoded == null
          || privateEncoded.length == 0) {
        throw new IllegalStateException("BC 返回的 ML-DSA-65 密钥编码不符合预期");
      }

      selfCheckMessage = "MengLing-MLDSA65-Software-KeyPair-SelfCheck-v1".getBytes("UTF-8");
      Signature selfCheckSigner = Signature.getInstance("MLDSA", PQC_PROVIDER);
      selfCheckSigner.initSign(pair.getPrivate());
      selfCheckSigner.update(selfCheckMessage);
      selfCheckSignature = selfCheckSigner.sign();
      Signature selfCheckVerifier = Signature.getInstance("MLDSA", PQC_PROVIDER);
      selfCheckVerifier.initVerify(decodePublicKey(rawPublic));
      selfCheckVerifier.update(selfCheckMessage);
      if (selfCheckSignature.length != SIGNATURE_LENGTH
          || !selfCheckVerifier.verify(selfCheckSignature)) {
        throw new IllegalStateException("新生成的 ML-DSA-65 公私钥自检失败");
      }

      encrypted = encrypt(ks, deviceId, privateEncoded);
      saved =
          prefs
              .edit()
              .putString(PUBLIC_KEY, toHex(rawPublic))
              .putString(PRIVATE_CIPHERTEXT, toHex(encrypted[1]))
              .putString(PRIVATE_IV, toHex(encrypted[0]))
              .commit();
      if (!saved) throw new IllegalStateException("无法保存 ML-DSA-65 加密私钥");
      return rawPublic;
    } catch (Exception e) {
      clear(rawPublic);
      try {
        prefs.edit().remove(PUBLIC_KEY).remove(PRIVATE_CIPHERTEXT).remove(PRIVATE_IV).commit();
        if (ks.containsAlias(AES_ALIAS)) ks.deleteEntry(AES_ALIAS);
      } catch (Exception cleanupError) {
        e.addSuppressed(cleanupError);
      }
      throw e;
    } finally {
      clear(privateEncoded);
      clear(selfCheckMessage);
      clear(selfCheckSignature);
      if (encrypted != null) {
        clear(encrypted[0]);
        clear(encrypted[1]);
      }
      pair = null;
    }
  }

  private static void verifyStoredSoftwareIdentity(
      String deviceId, SharedPreferences prefs, byte[] rawPublic) throws Exception {
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);
    byte[] cipherText = fromHex(prefs.getString(PRIVATE_CIPHERTEXT, ""));
    byte[] iv = fromHex(prefs.getString(PRIVATE_IV, ""));
    if (iv.length != 12 || cipherText.length < 16) {
      clear(cipherText);
      clear(iv);
      throw new IllegalStateException("ML-DSA-65 本地密文或 IV 格式异常");
    }
    byte[] encoded = null;
    byte[] challenge = null;
    byte[] signature = null;
    try {
      encoded = decrypt(ks, deviceId, iv, cipherText);
      PrivateKey privateKey =
          KeyFactory.getInstance("MLDSA", PQC_PROVIDER)
              .generatePrivate(new PKCS8EncodedKeySpec(encoded));
      challenge = "MengLing-MLDSA65-Software-KeyPair-SelfCheck-v1".getBytes("UTF-8");
      Signature signer = Signature.getInstance("MLDSA", PQC_PROVIDER);
      signer.initSign(privateKey);
      signer.update(challenge);
      signature = signer.sign();
      Signature verifier = Signature.getInstance("MLDSA", PQC_PROVIDER);
      verifier.initVerify(decodePublicKey(rawPublic));
      verifier.update(challenge);
      if (signature.length != SIGNATURE_LENGTH || !verifier.verify(signature)) {
        throw new IllegalStateException("ML-DSA-65 公私钥不匹配或软件签名自检失败");
      }
    } finally {
      clear(encoded);
      clear(cipherText);
      clear(iv);
      clear(challenge);
      clear(signature);
    }
  }

  public byte[] getPublicKey() {
    return publicKey.clone();
  }

  public boolean isNativeHardware() {
    return false;
  }

  public String getProtectionDescription() {
    return "ML-DSA-65：软件签名；AES-256-GCM 硬件密钥静态保护；签名时在短生命周期工作线程临时解密";
  }

  public byte[] sign(final byte[] message) throws Exception {
    if (message == null || message.length == 0) throw new IllegalArgumentException("签名消息不能为空");
    if (message.length > MAX_MESSAGE_LENGTH)
      throw new IllegalArgumentException("ML-DSA 签名消息超过本地上限");

    synchronized (LOCK) {
      if (!isSoftwareFallbackEnabled(context)) {
        throw new IllegalStateException("ML-DSA 软件签名已关闭；拒绝签名");
      }
      final byte[] messageCopy = message.clone();
      try {
        return runOnEphemeralThread(
            new Callable<byte[]>() {
              @Override
              public byte[] call() throws Exception {
                return signSoftwareOnWorker(messageCopy);
              }
            });
      } finally {
        clear(messageCopy);
      }
    }
  }

  private byte[] signSoftwareOnWorker(byte[] message) throws Exception {
    if (!isSoftwareFallbackEnabled(context)) {
      throw new IllegalStateException("ML-DSA 软件签名已关闭；拒绝解密私钥");
    }
    SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    byte[] cipherText = fromHex(prefs.getString(PRIVATE_CIPHERTEXT, ""));
    byte[] iv = fromHex(prefs.getString(PRIVATE_IV, ""));
    byte[] encoded = null;
    byte[] signature = null;
    try {
      if (cipherText.length < 16 || iv.length != 12) {
        throw new IllegalStateException("ML-DSA-65 加密私钥缺失或格式异常");
      }
      KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
      ks.load(null);
      encoded = decrypt(ks, deviceId, iv, cipherText);
      PrivateKey privateKey =
          KeyFactory.getInstance("MLDSA", PQC_PROVIDER)
              .generatePrivate(new PKCS8EncodedKeySpec(encoded));
      Signature signer = Signature.getInstance("MLDSA", PQC_PROVIDER);
      signer.initSign(privateKey, new java.security.SecureRandom());
      signer.update(message);
      signature = signer.sign();
      if (signature == null || signature.length != SIGNATURE_LENGTH) {
        clear(signature);
        signature = null;
        throw new IllegalStateException("ML-DSA-65 软件签名长度异常");
      }
      Signature check = Signature.getInstance("MLDSA", PQC_PROVIDER);
      check.initVerify(decodePublicKey(publicKey));
      check.update(message);
      if (!check.verify(signature)) throw new IllegalStateException("ML-DSA 本地验签失败");
      byte[] result = signature;
      signature = null;
      return result;
    } finally {
      clear(encoded);
      clear(cipherText);
      clear(iv);
      clear(signature);
    }
  }

  /**
   * Runs one sensitive software operation on a new, serialized, short-lived thread. This is
   * lifetime reduction only, not a security boundary.
   */
  private static <T> T runOnEphemeralThread(final Callable<T> operation) throws Exception {
    final AtomicReference<T> result = new AtomicReference<T>();
    final AtomicReference<Throwable> failure = new AtomicReference<Throwable>();
    Thread worker =
        new Thread(
            new Runnable() {
              @Override
              public void run() {
                try {
                  result.set(operation.call());
                } catch (Throwable error) {
                  failure.set(error);
                }
              }
            },
            "MengLing-MLDSA-Sensitive");
    worker.setDaemon(true);
    worker.start();

    boolean interrupted = false;
    while (worker.isAlive()) {
      try {
        worker.join();
      } catch (InterruptedException e) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread().interrupt();
      throw new InterruptedException("等待 ML-DSA 敏感操作结束时线程被中断；敏感工作线程已退出");
    }
    Throwable error = failure.get();
    if (error != null) {
      if (error instanceof Exception) throw (Exception) error;
      if (error instanceof Error) throw (Error) error;
      throw new IllegalStateException("ML-DSA 敏感操作失败", error);
    }
    return result.get();
  }

  private static PublicKey decodePublicKey(byte[] raw) throws Exception {
    org.bouncycastle.asn1.ASN1ObjectIdentifier oid =
        new org.bouncycastle.asn1.ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.18");
    SubjectPublicKeyInfo info =
        new SubjectPublicKeyInfo(new org.bouncycastle.asn1.x509.AlgorithmIdentifier(oid), raw);
    return KeyFactory.getInstance("MLDSA", PQC_PROVIDER)
        .generatePublic(new java.security.spec.X509EncodedKeySpec(info.getEncoded()));
  }

  private static byte[] extractRawPublic(PublicKey key) throws Exception {
    SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(key.getEncoded());
    return info.getPublicKeyData().getOctets();
  }

  private static byte[][] encrypt(KeyStore ks, String deviceId, byte[] plaintext) throws Exception {
    SecretKey key = getOrCreateHardwareAesKey(ks);
    requireHardwareBacked(key);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, key);
    cipher.updateAAD(aad(deviceId));
    byte[] iv = cipher.getIV();
    if (iv == null || iv.length != 12)
      throw new IllegalStateException("Android Keystore 返回的 GCM IV 长度异常");
    byte[] ciphertext = cipher.doFinal(plaintext);
    if (ciphertext == null || ciphertext.length != plaintext.length + 16) {
      clear(iv);
      clear(ciphertext);
      throw new IllegalStateException("AES-256-GCM 密文长度异常");
    }
    return new byte[][] {iv, ciphertext};
  }

  private static SecretKey getOrCreateHardwareAesKey(KeyStore ks) throws Exception {
    if (ks.containsAlias(AES_ALIAS)) {
      SecretKey existing = (SecretKey) ks.getKey(AES_ALIAS, null);
      requireHardwareBacked(existing);
      return existing;
    }

    Exception strongBoxFailure = null;
    if (Build.VERSION.SDK_INT >= 28) {
      try {
        generateAesKey(true);
        ks.load(null);
        SecretKey key = (SecretKey) ks.getKey(AES_ALIAS, null);
        requireHardwareBacked(key);
        return key;
      } catch (Exception e) {
        strongBoxFailure = e;
        deleteAesAlias(ks);
      }
    }
    try {
      generateAesKey(false);
      ks.load(null);
      SecretKey key = (SecretKey) ks.getKey(AES_ALIAS, null);
      requireHardwareBacked(key);
      return key;
    } catch (Exception teeFailure) {
      deleteAesAlias(ks);
      if (strongBoxFailure != null) teeFailure.addSuppressed(strongBoxFailure);
      throw new IllegalStateException(
          "设备无法提供经过验证的 StrongBox/TEE AES-256-GCM 密钥；拒绝软件级包装", teeFailure);
    }
  }

  private static void generateAesKey(boolean strongBox) throws Exception {
    KeyGenerator generator =
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
    KeyGenParameterSpec.Builder builder =
        new KeyGenParameterSpec.Builder(
                AES_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false);
    if (strongBox) {
      if (Build.VERSION.SDK_INT < 28) throw new IllegalStateException("系统不支持 StrongBox 请求接口");
      builder.setIsStrongBoxBacked(true);
    }
    generator.init(builder.build());
    generator.generateKey();
  }

  private static void deleteAesAlias(KeyStore ks) throws Exception {
    if (ks.containsAlias(AES_ALIAS)) ks.deleteEntry(AES_ALIAS);
  }

  private static void requireHardwareBacked(SecretKey key) throws Exception {
    if (key == null) throw new IllegalStateException("ML-DSA AES-256-GCM Keystore 密钥缺失");
    KeyInfo info =
        (KeyInfo)
            SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                .getKeySpec(key, KeyInfo.class);
    if (info.getKeySize() != 256) throw new IllegalStateException("ML-DSA 包装密钥不是 AES-256");
    int requiredPurposes = KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT;
    if (info.getPurposes() != requiredPurposes) throw new IllegalStateException("AES 包装密钥用途与预期不符");
    if (!contains(info.getBlockModes(), KeyProperties.BLOCK_MODE_GCM)
        || !contains(info.getEncryptionPaddings(), KeyProperties.ENCRYPTION_PADDING_NONE)) {
      throw new IllegalStateException("AES 包装密钥授权参数不是 GCM/NoPadding");
    }
    boolean hardwareBacked;
    if (Build.VERSION.SDK_INT >= 31) {
      int level = info.getSecurityLevel();
      hardwareBacked =
          level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
              || level == KeyProperties.SECURITY_LEVEL_STRONGBOX;
    } else {
      hardwareBacked = info.isInsideSecureHardware();
    }
    if (!hardwareBacked) throw new IllegalStateException("ML-DSA 私钥包装密钥不在 TEE/StrongBox 中");
    byte[] encoded = key.getEncoded();
    if (encoded != null) {
      clear(encoded);
      throw new IllegalStateException("Android Keystore AES 密钥材料可导出");
    }
  }

  private static boolean contains(String[] values, String expected) {
    if (values == null) return false;
    for (int i = 0; i < values.length; i++) if (expected.equals(values[i])) return true;
    return false;
  }

  private static byte[] decrypt(KeyStore ks, String deviceId, byte[] iv, byte[] ciphertext)
      throws Exception {
    if (iv == null || iv.length != 12 || ciphertext == null || ciphertext.length < 16) {
      throw new IllegalStateException("ML-DSA AES-GCM 密文或 IV 格式无效");
    }
    SecretKey key = (SecretKey) ks.getKey(AES_ALIAS, null);
    if (key == null) throw new IllegalStateException("Android Keystore ML-DSA AES-256 密钥不存在");
    requireHardwareBacked(key);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
    cipher.updateAAD(aad(deviceId));
    return cipher.doFinal(ciphertext);
  }

  private static byte[] aad(String deviceId) throws Exception {
    return ("MengLing-MLDSA65-PKCS8-v3:" + deviceId).getBytes("UTF-8");
  }

  private static String toHex(byte[] data) {
    StringBuilder out = new StringBuilder(data.length * 2);
    for (int i = 0; i < data.length; i++) {
      int value = data[i] & 255;
      out.append("0123456789abcdef".charAt(value >>> 4));
      out.append("0123456789abcdef".charAt(value & 15));
    }
    return out.toString();
  }

  private static byte[] fromHex(String value) {
    if (value == null || value.length() > 65536 || (value.length() & 1) != 0) return new byte[0];
    byte[] out = new byte[value.length() / 2];
    for (int i = 0; i < out.length; i++) {
      int high = Character.digit(value.charAt(i * 2), 16);
      int low = Character.digit(value.charAt(i * 2 + 1), 16);
      if (high < 0 || low < 0) {
        clear(out);
        return new byte[0];
      }
      out[i] = (byte) ((high << 4) | low);
    }
    return out;
  }

  private static void clear(byte[] value) {
    if (value != null) for (int i = 0; i < value.length; i++) value[i] = 0;
  }
}
