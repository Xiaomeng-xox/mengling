package com.example.mengling;

import java.io.*;
import java.net.InetAddress;
import java.util.*;

/** 读取内置 GeoIP 和 GeoSite 数据，按组加载路由规则。 */
final class GeoData {
  interface Source {
    InputStream open(String name) throws IOException;
  }

  private static final int MAX_GROUP = 8 * 1024 * 1024, MAX_RECORDS = 350000;
  private static Source source, original;
  private static Map<String, Entry> index;

  static synchronized void init(final Source assets) {
    if (original != null) return;
    original = source = new Source() {
      private byte[] bundledIndex;

      public InputStream open(String name) throws IOException {
        if (!"geo/index.tsv".equals(name)) return assets.open(name);
        synchronized (this) {
          if (bundledIndex == null) bundledIndex = GeoDownload.buildIndex(assets);
          return new ByteArrayInputStream(bundledIndex);
        }
      }
    };
  }

  static synchronized Source bundled() {
    return original;
  }

  static synchronized Source replace(Source next) {
    Source previous = source;
    source = next;
    index = null;
    domestic = null;
    return previous;
  }

  private static final class Entry {
    final String file;
    final int offset, length, count, regex;

    Entry(String[] f) {
      file = f[1];
      offset = Integer.parseInt(f[2]);
      length = Integer.parseInt(f[3]);
      count = Integer.parseInt(f[4]);
      regex = Integer.parseInt(f[5]);
    }
  }

  private static synchronized Map<String, Entry> index() throws IOException {
    if (index != null) return index;
    if (source == null) throw new IOException("geo_source_missing");
    Map<String, Entry> map = new HashMap<String, Entry>();
    BufferedReader r =
        new BufferedReader(new InputStreamReader(source.open("geo/index.tsv"), "UTF-8"));
    try {
      String line;
      while ((line = r.readLine()) != null) {
        String[] f = line.split("\t", -1);
        if (f.length != 6 || map.size() >= 5000) throw new IOException("geo_index");
        Entry e = new Entry(f);
        if (!e.file.matches("geoip.dat|geosite.dat|geoip-only-cn-private.dat")
            || e.offset < 0
            || e.length <= 0
            || e.count < 0
            || e.regex < 0
            || e.regex > e.count
            || map.put(f[0], e) != null) throw new IOException("geo_index");
      }
    } finally {
      r.close();
    }
    index = map;
    return map;
  }

  static boolean isGeo(String s) {
    return s.startsWith("geoip:") || s.startsWith("geoip-cn:") || s.startsWith("geosite:");
  }

  static int count(String name) throws IOException {
    return entry(name).count;
  }

  static int regex(String name) throws IOException {
    return entry(name).regex;
  }

  static String[] names() throws IOException {
    String[] a = index().keySet().toArray(new String[0]);
    Arrays.sort(a);
    return a;
  }

  private static Entry entry(String name) throws IOException {
    Entry e = index().get(name);
    if (e == null || e.length > MAX_GROUP || e.count > MAX_RECORDS)
      throw new IOException("geo_group_missing_or_large");
    return e;
  }

  static final class Proto {
    final byte[] b;
    int p;
    final int end;

    Proto(byte[] a) {
      this(a, 0, a.length);
    }

    Proto(byte[] a, int p, int end) {
      b = a;
      this.p = p;
      this.end = end;
    }

    boolean more() {
      return p < end;
    }

    long var() throws IOException {
      long n = 0;
      for (int shift = 0; shift < 64; shift += 7) {
        if (p >= end) throw new EOFException("geo_varint");
        int x = b[p++] & 255;
        if (shift == 63 && x > 1) throw new IOException("geo_varint");
        n |= (long) (x & 127) << shift;
        if ((x & 128) == 0) return n;
      }
      throw new IOException("geo_varint");
    }

    int tag() throws IOException {
      long n = var();
      if (n <= 0 || n > Integer.MAX_VALUE) throw new IOException("geo_tag");
      return (int) n;
    }

    Proto sub() throws IOException {
      long n = var();
      if (n < 0 || n > end - p) throw new IOException("geo_length");
      int start = p;
      p += (int) n;
      return new Proto(b, start, p);
    }

    byte[] bytes() throws IOException {
      Proto s = sub();
      return Arrays.copyOfRange(b, s.p, s.end);
    }

    String text() throws IOException {
      Proto s = sub();
      if (s.end - s.p > 4096) throw new IOException("geo_text");
      return new String(b, s.p, s.end - s.p, "UTF-8");
    }

    void skip(int tag) throws IOException {
      switch (tag & 7) {
        case 0:
          var();
          return;
        case 2:
          sub();
          return;
        case 1:
          advance(8);
          return;
        case 5:
          advance(4);
          return;
        default:
          throw new IOException("geo_wire");
      }
    }

    void advance(int n) throws IOException {
      if (n > end - p) throw new EOFException("geo_skip");
      p += n;
    }
  }

  static final class Group {
    final boolean site;
    final boolean inverse;
    final String[] full, suffix, plain;
    final long[][] v4;
    final List<Cidr> v6;

    Group(
        boolean s,
        boolean i,
        ArrayList<String> f,
        ArrayList<String> d,
        ArrayList<String> p,
        ArrayList<long[]> v,
        ArrayList<Cidr> six) {
      site = s;
      inverse = i;
      full = sorted(f);
      suffix = sorted(d);
      plain = p.toArray(new String[0]);
      v6 = six;
      Collections.sort(
          v,
          new Comparator<long[]>() {
            public int compare(long[] a, long[] b) {
              return a[0] < b[0] ? -1 : a[0] == b[0] ? 0 : 1;
            }
          });
      ArrayList<long[]> merged = new ArrayList<long[]>();
      for (long[] r : v) {
        if (merged.isEmpty() || r[0] > merged.get(merged.size() - 1)[1] + 1) merged.add(r);
        else {
          long[] last = merged.get(merged.size() - 1);
          last[1] = Math.max(last[1], r[1]);
        }
      }
      v4 = merged.toArray(new long[0][]);
    }

    private static String[] sorted(ArrayList<String> a) {
      String[] r = a.toArray(new String[0]);
      Arrays.sort(r);
      return r;
    }

    boolean matches(String host, boolean literal) throws Exception {
      if (site) {
        if (literal) return false;
        if (Arrays.binarySearch(full, host) >= 0) return true;
        for (int i = 0; ; ) {
          if (Arrays.binarySearch(suffix, host.substring(i)) >= 0) return true;
          int next = host.indexOf('.', i);
          if (next < 0) break;
          i = next + 1;
        }
        for (String p : plain) if (host.contains(p)) return true;
        return false;
      }
      if (!literal) return false;
      byte[] addr = InetAddress.getByName(host).getAddress();
      boolean yes = false;
      if (addr.length == 4) {
        long x = number(addr);
        int lo = 0, hi = v4.length - 1;
        while (lo <= hi) {
          int m = (lo + hi) >>> 1;
          long[] r = v4[m];
          if (x < r[0]) hi = m - 1;
          else if (x > r[1]) lo = m + 1;
          else {
            yes = true;
            break;
          }
        }
      } else
        for (Cidr c : v6) {
          if (c.matches(addr)) {
            yes = true;
            break;
          }
        }
      return inverse ? !yes : yes;
    }
  }

  private static long number(byte[] b) {
    long v = 0;
    for (byte x : b) v = (v << 8) | (x & 255);
    return v;
  }

  private static final class Cidr {
    final byte[] ip;
    final int prefix;

    Cidr(byte[] b, int n) {
      ip = b;
      prefix = n;
    }

    boolean matches(byte[] a) {
      if (a.length != ip.length) return false;
      int n = prefix / 8;
      for (int i = 0; i < n; i++) if (a[i] != ip[i]) return false;
      return prefix % 8 == 0 || ((a[n] ^ ip[n]) & (255 << (8 - prefix % 8))) == 0;
    }
  }

  static synchronized Group load(String name) throws IOException {
    return load(name, false);
  }

  private static Group domestic;

  static synchronized Group domesticHints() throws IOException {
    if (domestic == null) domestic = load("geosite:cn", true);
    return domestic;
  }

  private static Group load(String name, boolean hintsOnly) throws IOException {
    Entry e = entry(name);
    byte[] b = new byte[e.length];
    InputStream in = source.open("geo/" + e.file);
    try {
      long left = e.offset;
      while (left > 0) {
        long n = in.skip(left);
        if (n <= 0) {
          if (in.read() < 0) throw new EOFException("geo_offset");
          n = 1;
        }
        left -= n;
      }
      new DataInputStream(in).readFully(b);
    } finally {
      in.close();
    }
    boolean site = name.startsWith("geosite:"), inverse = false;
    int count = 0, regex = 0;
    String code = null;
    ArrayList<String> full = new ArrayList<String>(),
        suffix = new ArrayList<String>(),
        plain = new ArrayList<String>();
    ArrayList<long[]> v4 = new ArrayList<long[]>();
    ArrayList<Cidr> v6 = new ArrayList<Cidr>();
    Proto root = new Proto(b);
    while (root.more()) {
      int t = root.tag();
      if (t == 10) {
        code = root.text();
        continue;
      }
      if (!site && t == 24) {
        inverse = root.var() != 0;
        continue;
      }
      if (t != 18) {
        root.skip(t);
        continue;
      }
      if (++count > MAX_RECORDS) throw new IOException("geo_count");
      Proto sub = root.sub();
      if (site) {
        int type = 0;
        String value = null;
        while (sub.more()) {
          int f = sub.tag();
          if (f == 8) type = (int) sub.var();
          else if (f == 18) value = sub.text();
          else sub.skip(f);
        }
        if (value == null || value.length() == 0) throw new IOException("geo_domain");
        value = value.toLowerCase(Locale.ROOT);
        if (type == 0) {
          if (!hintsOnly) plain.add(value);
        } else if (type == 1) regex++;
        else if (type == 2) suffix.add(value);
        else if (type == 3) full.add(value);
        else throw new IOException("geo_domain_type");
      } else {
        byte[] ip = null;
        int prefix = 0;
        while (sub.more()) {
          int f = sub.tag();
          if (f == 10) ip = sub.bytes();
          else if (f == 16) prefix = (int) sub.var();
          else sub.skip(f);
        }
        if (ip == null
            || (ip.length != 4 && ip.length != 16)
            || prefix < 0
            || prefix > ip.length * 8) throw new IOException("geo_cidr");
        if (ip.length == 4) {
          long mask = prefix == 0 ? 0 : 0xffffffffL << (32 - prefix) & 0xffffffffL;
          long start = number(ip) & mask;
          v4.add(new long[] {start, start | (~mask & 0xffffffffL)});
        } else v6.add(new Cidr(ip, prefix));
      }
    }
    if (code == null
        || !name.substring(name.indexOf(':') + 1).equals(code.toLowerCase(Locale.ROOT))
        || count != e.count
        || regex != e.regex) throw new IOException("geo_index_mismatch");
    if (regex != 0 && !hintsOnly)
      throw new IOException("geo_regex_unsupported"); // no silent omissions or Java-regex ReDoS
    return new Group(site, inverse, full, suffix, plain, v4, v6);
  }
}
