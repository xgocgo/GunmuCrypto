# apksigner 内部可能依赖反射与 JCA provider 名称
-keep class com.android.apksig.** { *; }
-keep class com.android.apksigner.** { *; }
-keep class org.conscrypt.** { *; }
-dontwarn org.conscrypt.**
-dontwarn javax.annotation.**
-dontwarn org.bouncycastle.**

# 引擎被 Kotlin UI 直接调用，保留公开 API 便于排查
-keep class com.gunmu.crypto.engine.** { public *; }

-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
