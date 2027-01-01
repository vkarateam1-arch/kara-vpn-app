# The VPN core (libbox/go) ships its own consumer rules; keep our code readable in crash reports and safe from shrinking.
-keep class app.kalan.** { *; }
-keep class go.** { *; }
-keep class io.nekohasekai.** { *; }
-dontwarn org.slf4j.**

# --- Room / WorkManager / androidx.startup ----------------------------------
# androidx.startup runs WorkManager's initializer from InitializationProvider, i.e.
# BEFORE the first Activity exists. Room builds androidx.work.impl.WorkDatabase_Impl
# with Class.getDeclaredConstructor(), and room-runtime's own consumer rule
# ("-keep class * extends androidx.room.RoomDatabase") only preserves the class NAME,
# so R8 was free to delete WorkDatabase_Impl.<init>() / WorkDatabase.<init>().
# The result was:
#   RuntimeException: Unable to get provider androidx.startup.InitializationProvider
#   Caused by: Failed to create an instance of class androidx.work.impl.WorkDatabase
# which killed the process in handleBindApplication and the app never opened.
# Keep the whole reflection surface, not just the names.
-keep class androidx.room.** { *; }
-keep class * extends androidx.room.RoomDatabase { *; }
-keep class androidx.sqlite.** { *; }
-keep class androidx.work.** { *; }
-keep class androidx.startup.** { *; }
-keep class * extends androidx.startup.Initializer { *; }
-dontwarn androidx.room.paging.**
