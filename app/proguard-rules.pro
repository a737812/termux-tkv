# JNI 入口：类名与方法名必须保留（Java_io_termux_NativeTerm_*）
-keep class io.termux.NativeTerm { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class io.termux.TermSession { *; }
-keep class io.termux.TkvBridge { *; }
