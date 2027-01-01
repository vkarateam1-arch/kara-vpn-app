// Repository order measured from Iran: Aliyun mirrors first (fastest/most
// reliable for Google and Central artifacts there), Tencent Nexus next as a
// Central fallback, then direct Google/Maven Central. Skipped on CI (GitHub
// sets CI=true) where direct repositories are fast and canonical.
pluginManagement {
    repositories {
        if (System.getenv("CI") == null) {
            maven { url = uri("https://maven.aliyun.com/repository/google") }
            maven { url = uri("https://maven.aliyun.com/repository/gradle-plugin") }
            maven { url = uri("https://maven.aliyun.com/repository/public") }
            maven { url = uri("https://mirrors.cloud.tencent.com/nexus/repository/maven-public") }
        }
        google(); mavenCentral(); gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        if (System.getenv("CI") == null) {
            maven { url = uri("https://maven.aliyun.com/repository/google") }
            maven { url = uri("https://maven.aliyun.com/repository/public") }
            maven { url = uri("https://mirrors.cloud.tencent.com/nexus/repository/maven-public") }
        }
        google(); mavenCentral()
    }
}
rootProject.name = "SaeedVPN"
include(":app")
