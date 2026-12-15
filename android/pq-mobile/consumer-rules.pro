# Applied to every app that depends on this AAR.
#
# JNA binds native symbols and C structs by reflection: R8 must not rename or
# strip JNA itself, nor the generated UniFFI classes that extend its types
# (Structure field order is read reflectively, Library interfaces are proxied).
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.pq_mobile_ffi.** { *; }
# JNA references desktop AWT classes that do not exist on Android.
-dontwarn java.awt.**
