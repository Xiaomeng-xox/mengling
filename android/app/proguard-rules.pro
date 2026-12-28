# 保留崩溃定位所需的行号及运行时类型信息，使用 R8 默认命名。
-keepattributes SourceFile,LineNumberTable,Signature,InnerClasses,EnclosingMethod,*Annotation*
-renamesourcefileattribute SourceFile

# Android 入口及由本地库按名称查找的 Java 接口。
-keep class com.example.mengling.MainActivity { public <init>(); }
-keep class com.example.mengling.MengVpnService { public <init>(); }
-keep class hev.htproxy.TProxyService { *; }
-keep class com.example.mengling.H3Lane { *; }
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}
