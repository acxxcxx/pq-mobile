# JNA and the generated UniFFI bindings are reached by reflection; see the same
# rules in ../pq-mobile/consumer-rules.pro.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.pq_mobile_solana_ffi.** { *; }
-dontwarn java.awt.**
