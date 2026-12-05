# AegisVault Android R8/ProGuard rules
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-keep class com.aegisvault.android.crypto.** { *; }
-keep class com.aegisvault.android.net.** { *; }
-keep class com.aegisvault.android.security.** { *; }
-keepattributes Signature, InnerClasses, EnclosingMethod
