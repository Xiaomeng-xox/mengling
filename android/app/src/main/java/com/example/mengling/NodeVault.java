package com.example.mengling;

import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.IOException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.*;

/** 串行读写加密的节点列表。解密密钥丢失时保留原数据。 */
final class NodeVault {
  private static final String ALIAS = "mengling.nodes.aes.v1", FIELD = "nodes_sealed_v1";
  private static final int LIMIT = 4 * 1024 * 1024;
  private static final ExecutorService IO = Executors.newSingleThreadExecutor();
  private final SharedPreferences prefs;
  private final java.util.concurrent.atomic.AtomicLong serial =
      new java.util.concurrent.atomic.AtomicLong();

  interface Callback {
    void done(String data);
  }

  NodeVault(SharedPreferences prefs) {
    this.prefs = prefs;
  }

  private SecretKey key(boolean create) throws Exception {
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);
    if (ks.containsAlias(ALIAS)) return (SecretKey) ks.getKey(ALIAS, null);
    if (!create) throw new IOException();
    KeyGenerator gen = KeyGenerator.getInstance("AES", "AndroidKeyStore");
    gen.init(
        new KeyGenParameterSpec.Builder(
                ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build());
    return gen.generateKey();
  }

  static byte[] seal(SecretKey key, byte[] input) throws Exception {
    if (input.length > LIMIT) throw new IOException();
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, key);
    c.updateAAD(ALIAS.getBytes("UTF-8"));
    byte[] iv = c.getIV();
    if (iv == null || iv.length != 12) throw new IOException();
    byte[] ct = c.doFinal(input);
    byte[] packed = Arrays.copyOf(iv, 12 + ct.length);
    System.arraycopy(ct, 0, packed, 12, ct.length);
    return packed;
  }

  static byte[] open(SecretKey key, byte[] packed) throws Exception {
    if (packed.length < 28 || packed.length > LIMIT + 28) throw new IOException();
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, packed, 0, 12));
    c.updateAAD(ALIAS.getBytes("UTF-8"));
    return c.doFinal(packed, 12, packed.length - 12);
  }

  void read(final Callback callback) {
    IO.execute(
        new Runnable() {
          public void run() {
            byte[] raw = null;
            String data = null;
            try {
              if (prefs.contains(FIELD)) {
                String encoded = prefs.getString(FIELD, "");
                if (encoded.length() > 6 * 1024 * 1024) throw new IOException();
                raw = open(key(false), Base64.decode(encoded, Base64.NO_WRAP));
                data = new String(raw, "UTF-8");
              } else {
                data = prefs.getString("nodes", "[]");
                if (data == null || data.length() > LIMIT) throw new IOException();
              }
            } catch (Exception failure) {
              data = null;
            } catch (OutOfMemoryError low) {
              data = null;
            } finally {
              if (raw != null) Arrays.fill(raw, (byte) 0);
            }
            callback.done(data);
          }
        });
  }

  // 与保存共用串行队列，避免重启时读取编辑前的节点。仅在 VPN 工作线程调用。
  NodeFields sessionNode(String id) throws Exception {
    ArrayBlockingQueue<String> result = new ArrayBlockingQueue<>(1);
    read(data -> result.offer(data == null ? "" : data));
    String data = result.poll(5, TimeUnit.SECONDS);
    if (data == null || data.isEmpty()) throw new IOException("node_store_unavailable");
    JSONArray rows = new JSONArray(data);
    if (rows.length() > 200) throw new IOException("node_store_invalid");
    NodeFields match = null;
    for (int i = 0; i < rows.length(); i++) {
      JSONObject row = rows.getJSONObject(i);
      if (!id.equals(row.getString("id"))) continue;
      if (match != null) throw new IOException("node_duplicate");
      match = new NodeFields(row.getString("raw"));
    }
    if (match == null) throw new IOException("node_missing");
    return match;
  }

  // 跳过已被替代的快照，写入前先解密核对内容。
  void save(
      final String[][] rows,
      final String selected,
      final Runnable error) {
    final long ticket = serial.incrementAndGet();
    IO.execute(
        new Runnable() {
          public void run() {
            if (serial.get() != ticket) return;
            byte[] raw = null, check = null;
            try {
              JSONArray list = new JSONArray();
              for (String[] row : rows)
                list.put(new JSONObject().put("id", row[0]).put("raw", row[1]));
              raw = list.toString().getBytes("UTF-8");
              SecretKey k = key(!prefs.contains(FIELD));
              byte[] packed = seal(k, raw);
              check = open(k, packed);
              if (!Arrays.equals(raw, check)) throw new IOException();
              if (serial.get() != ticket) return;
              if (!prefs
                  .edit()
                  .putString(FIELD, Base64.encodeToString(packed, Base64.NO_WRAP))
                  .putString("selected_id", selected)
                  .remove("nodes")
                  .remove("selected")
                  .commit()) throw new IOException();
            } catch (Exception failure) {
              error.run();
            } catch (OutOfMemoryError low) {
              error.run();
            } finally {
              if (raw != null) Arrays.fill(raw, (byte) 0);
              if (check != null) Arrays.fill(check, (byte) 0);
            }
          }
        });
  }
}
