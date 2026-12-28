package com.example.mengling;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

/** 使用 Android Keystore 中的 P-384 私钥签名，关联同一设备的 ML-DSA 身份。 */
public final class DeviceIdentity {
  private static final String PREFS = "mengling_identity_p384_v1";
  private static final String KEY_ALIAS = "mengling.identity.ecdsa.p384.v1";
  private static final String DEVICE_ID = "device_id";
  private static final String PUBLIC_KEY = "public_key";
  private static final BigInteger P384_ORDER =
      new BigInteger(
          "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
          16);
  private static final BigInteger P384_HALF_ORDER = P384_ORDER.shiftRight(1);
  private static final Object LOCK = new Object();

  private final Context context;
  private final String deviceId;
  private final byte[] publicKey;
  private final String securityLevel;
  private final MLDSAIdentity mldsaIdentity;

  private DeviceIdentity(
      Context context,
      String deviceId,
      byte[] publicKey,
      String securityLevel,
      MLDSAIdentity mldsaIdentity) {
    this.context = context.getApplicationContext();
    this.deviceId = deviceId;
    this.publicKey = publicKey.clone();
    this.securityLevel = securityLevel;
    this.mldsaIdentity = mldsaIdentity;
  }

  // 从系统密钥库加载设备身份，首次使用时创建密钥。
  public static DeviceIdentity loadOrCreate(Context context) throws Exception {
    if (context == null) throw new IllegalArgumentException("Context 不能为空");
    synchronized (LOCK) {
      Context app = context.getApplicationContext();
      SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
      KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
      ks.load(null);
      if (ks.containsAlias(KEY_ALIAS)) {
        java.security.cert.Certificate cert = ks.getCertificate(KEY_ALIAS);
        if (cert == null || !(cert.getPublicKey() instanceof ECPublicKey)) {
          throw new IllegalStateException("Keystore 身份公钥缺失或类型错误，拒绝自动重建");
        }
        requireCurve((ECPublicKey) cert.getPublicKey());
        byte[] encoded = cert.getPublicKey().getEncoded();
        String stored = prefs.getString(PUBLIC_KEY, null);
        String id = prefs.getString(DEVICE_ID, null);
        if (!isValidDeviceId(id)
            || stored == null
            || !MessageDigest.isEqual(encoded, fromHex(stored))) {
          throw new IllegalStateException("本地身份元数据与硬件密钥不匹配，拒绝自动重建");
        }
        PrivateKey privateKey = (PrivateKey) ks.getKey(KEY_ALIAS, null);
        String level = getSecurityLevel(privateKey);
        requireHardwareLevel(level);
        DeviceIdentity identity =
            new DeviceIdentity(app, id, encoded, level, boundSigner(app, id, prefs));
        Diagnostics.event("identity", "load", "existing", -1);
        return identity;
      }
      if (prefs.contains("pq_sha384") || prefs.contains(DEVICE_ID) || prefs.contains(PUBLIC_KEY)) {
        throw new IllegalStateException("身份元数据存在但 Keystore 私钥丢失；拒绝自动生成新身份");
      }

      KeyPair pair;
      try {
        if (Build.VERSION.SDK_INT >= 28) pair = generateKeyPair(true);
        else throw new IllegalStateException("系统版本不支持 StrongBox API");
      } catch (Exception strongBoxError) {
        deleteAliasIfPresent();
        pair = generateKeyPair(false);
      }
      if (!(pair.getPublic() instanceof ECPublicKey)) throw new IllegalStateException("生成的公钥不是 EC");
      requireCurve((ECPublicKey) pair.getPublic());
      byte[] encoded = pair.getPublic().getEncoded();
      byte[] idBytes = new byte[16];
      new java.security.SecureRandom().nextBytes(idBytes);
      String id = toHex(idBytes);
      for (int i = 0; i < idBytes.length; i++) idBytes[i] = 0;
      boolean saved =
          prefs.edit().putString(DEVICE_ID, id).putString(PUBLIC_KEY, toHex(encoded)).commit();
      if (!saved) {
        deleteAliasIfPresent();
        throw new IllegalStateException("无法保存设备身份元数据");
      }
      KeyStore verify = KeyStore.getInstance("AndroidKeyStore");
      verify.load(null);
      PrivateKey privateKey = (PrivateKey) verify.getKey(KEY_ALIAS, null);
      String level = getSecurityLevel(privateKey);
      try {
        requireHardwareLevel(level);
      } catch (Exception e) {
        deleteAliasIfPresent();
        prefs.edit().clear().commit();
        throw e;
      }
      DeviceIdentity identity =
          new DeviceIdentity(app, id, encoded, level, boundSigner(app, id, prefs));
      Diagnostics.event("identity", "load", "created", -1);
      return identity;
    }
  }

  private static KeyPair generateKeyPair(boolean strongBox) throws Exception {
    KeyPairGenerator generator =
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
    KeyGenParameterSpec.Builder builder =
        new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp384r1"))
            .setDigests(KeyProperties.DIGEST_SHA384)
            .setUserAuthenticationRequired(false);
    if (Build.VERSION.SDK_INT >= 28 && strongBox) builder.setIsStrongBoxBacked(true);
    generator.initialize(builder.build());
    return generator.generateKeyPair();
  }

  private static void deleteAliasIfPresent() throws Exception {
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);
    if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS);
  }

  private static MLDSAIdentity boundSigner(Context app, String id, SharedPreferences prefs)
      throws Exception {
    String expected = prefs.getString("pq_sha384", null);
    MLDSAIdentity signer = MLDSAIdentity.loadOrCreate(app, id, expected == null);
    String hash = toHex(MessageDigest.getInstance("SHA-384").digest(signer.getPublicKey()));
    if (expected == null) {
      if (!prefs.edit().putString("pq_sha384", hash).commit())
        throw new java.io.IOException("双签绑定保存失败");
    } else if (!expected.equals(hash)) throw new IllegalStateException("已绑定的 ML-DSA 公钥不一致");
    return signer;
  }

  private static void requireCurve(ECPublicKey key) {
    if (key.getParams() == null
        || key.getParams().getCurve().getField().getFieldSize() != 384
        || !P384_ORDER.equals(key.getParams().getOrder())) {
      throw new IllegalStateException("硬件曲线与 P-384 不符");
    }
  }

  private static void requireHardwareLevel(String level) {
    if (level == null || level.contains("软件级") || level.contains("无法确认")) {
      throw new IllegalStateException(
          "设备未能证明 Android Keystore 私钥位于 TEE/StrongBox；为避免软件密钥降级，拒绝初始化身份");
    }
  }

  private static String getSecurityLevel(PrivateKey key) {
    try {
      KeyInfo info =
          (KeyInfo)
              KeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore")
                  .getKeySpec(key, KeyInfo.class);
      if (info.getOrigin() != KeyProperties.ORIGIN_GENERATED
          || info.getKeySize() != 384
          || key.getEncoded() != null
          || info.getPurposes() != KeyProperties.PURPOSE_SIGN) return null;
      if (Build.VERSION.SDK_INT >= 31) {
        if (info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_STRONGBOX)
          return "StrongBox（硬件内签名）";
        if (info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
          return "TEE（硬件内签名）";
        return null;
      }
      return info.isInsideSecureHardware() ? "硬件安全区（签名）" : "Android Keystore（软件级，非硬件保护）";
    } catch (Exception e) {
      return "Android Keystore（硬件等级无法确认）";
    }
  }

  public String getDeviceId() {
    return deviceId;
  }

  public byte[] getPublicKey() {
    return publicKey.clone();
  }

  public String getStorageLevel() {
    return securityLevel + "；" + mldsaIdentity.getProtectionDescription();
  }

  public boolean isMLDSANativeHardware() {
    return mldsaIdentity.isNativeHardware();
  }

  public String getKeyAlgorithm() {
    return "ecdsa-p384+mldsa65";
  }

  public byte[] getMLDSAPublicKey() {
    return mldsaIdentity.getPublicKey();
  }

  public byte[] signMLDSA(byte[] message) throws Exception {
    return mldsaIdentity.sign(message);
  }

  public byte[] sign(byte[] message) throws Exception {
    if (message == null) throw new IllegalArgumentException("签名消息不能为空");
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);
    PrivateKey privateKey = (PrivateKey) ks.getKey(KEY_ALIAS, null);
    if (privateKey == null) throw new IllegalStateException("硬件身份私钥不存在，拒绝降级或重建");
    requireHardwareLevel(getSecurityLevel(privateKey));
    java.security.cert.Certificate cert = ks.getCertificate(KEY_ALIAS);
    if (cert == null || !MessageDigest.isEqual(publicKey, cert.getPublicKey().getEncoded()))
      throw new IllegalStateException("签名密钥已变化");
    Signature signer = Signature.getInstance("SHA384withECDSA");
    signer.initSign(privateKey);
    signer.update(message);
    byte[] result = normalizeLowS(signer.sign());
    Signature verifier = Signature.getInstance("SHA384withECDSA");
    verifier.initVerify(cert.getPublicKey());
    verifier.update(message);
    if (!verifier.verify(result)) throw new IllegalStateException("P-384 本地验签失败");
    return result;
  }

  // Android Keystore controls nonce generation. We normalize only the public
  // DER signature; the non-exportable private key never leaves Keystore.
  private static byte[] normalizeLowS(byte[] der) throws Exception {
    if (der == null || der.length < 8 || der.length > 104) {
      throw new IllegalStateException("Keystore 返回的 ECDSA 签名长度非法");
    }
    int[] offset = new int[] {0};
    if (readByte(der, offset) != 0x30) throw new IllegalStateException("ECDSA 签名不是 DER SEQUENCE");
    int sequenceLength = readLength(der, offset);
    if (sequenceLength != der.length - offset[0])
      throw new IllegalStateException("ECDSA DER 长度不匹配或存在尾随数据");
    BigInteger r = readDerInteger(der, offset);
    BigInteger s = readDerInteger(der, offset);
    if (offset[0] != der.length) throw new IllegalStateException("ECDSA DER 存在尾随数据");
    if (r.signum() <= 0
        || r.compareTo(P384_ORDER) >= 0
        || s.signum() <= 0
        || s.compareTo(P384_ORDER) >= 0) {
      throw new IllegalStateException("ECDSA 签名分量超出 P-384 范围");
    }
    if (s.compareTo(P384_HALF_ORDER) > 0) s = P384_ORDER.subtract(s);
    return encodeDerSignature(r, s);
  }

  private static BigInteger readDerInteger(byte[] der, int[] offset) {
    if (readByte(der, offset) != 0x02) throw new IllegalStateException("ECDSA DER INTEGER 缺失");
    int length = readLength(der, offset);
    if (length < 1 || length > 49 || offset[0] + length > der.length)
      throw new IllegalStateException("ECDSA DER INTEGER 长度非法");
    int first = der[offset[0]] & 255;
    if ((first & 0x80) != 0) throw new IllegalStateException("ECDSA DER INTEGER 不允许负数");
    if (length > 1 && first == 0 && (der[offset[0] + 1] & 0x80) == 0)
      throw new IllegalStateException("ECDSA DER INTEGER 非最短编码");
    byte[] value = new byte[length];
    System.arraycopy(der, offset[0], value, 0, length);
    offset[0] += length;
    return new BigInteger(1, value);
  }

  private static int readByte(byte[] data, int[] offset) {
    if (offset[0] >= data.length) throw new IllegalStateException("ECDSA DER 数据截断");
    return data[offset[0]++] & 255;
  }

  private static int readLength(byte[] data, int[] offset) {
    int first = readByte(data, offset);
    if (first < 0x80) return first;
    int count = first & 0x7f;
    if (count != 1 || offset[0] >= data.length) throw new IllegalStateException("ECDSA DER 长度编码非法");
    int value = readByte(data, offset);
    if (value < 0x80) throw new IllegalStateException("ECDSA DER 长度不是最短编码");
    return value;
  }

  private static byte[] encodeDerSignature(BigInteger r, BigInteger s) {
    byte[] rb = derInteger(r);
    byte[] sb = derInteger(s);
    int contentLength = rb.length + sb.length;
    byte[] out = new byte[2 + contentLength];
    int p = 0;
    out[p++] = 0x30;
    out[p++] = (byte) contentLength;
    System.arraycopy(rb, 0, out, p, rb.length);
    p += rb.length;
    System.arraycopy(sb, 0, out, p, sb.length);
    return out;
  }

  private static byte[] derInteger(BigInteger value) {
    byte[] raw = value.toByteArray();
    byte[] out = new byte[2 + raw.length];
    out[0] = 0x02;
    out[1] = (byte) raw.length;
    System.arraycopy(raw, 0, out, 2, raw.length);
    return out;
  }

  private static boolean isValidDeviceId(String value) {
    if (value == null || value.length() != 32) return false;
    for (int i = 0; i < value.length(); i++)
      if (Character.digit(value.charAt(i), 16) < 0) return false;
    return true;
  }

  static String toHex(byte[] data) {
    StringBuilder out = new StringBuilder(data.length * 2);
    for (byte b : data) {
      int v = b & 255;
      out.append("0123456789abcdef".charAt(v >>> 4));
      out.append("0123456789abcdef".charAt(v & 15));
    }
    return out.toString();
  }

  private static byte[] fromHex(String value) {
    if (value == null || (value.length() & 1) != 0) return new byte[0];
    byte[] out = new byte[value.length() / 2];
    for (int i = 0; i < out.length; i++) {
      int h = Character.digit(value.charAt(i * 2), 16),
          l = Character.digit(value.charAt(i * 2 + 1), 16);
      if (h < 0 || l < 0) return new byte[0];
      out[i] = (byte) ((h << 4) | l);
    }
    return out;
  }

  static void clear(byte[] value) {
    if (value != null) for (int i = 0; i < value.length; i++) value[i] = 0;
  }
}
