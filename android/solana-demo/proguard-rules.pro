# JNA and the generated UniFFI bindings are reached by reflection. The same rules
# ship with the pq-mobile AAR, which this app does not use.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.pq_mobile_solana_ffi.** { *; }
-dontwarn java.awt.**
