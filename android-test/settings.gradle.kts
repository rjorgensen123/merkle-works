// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "mtc-android-test"
include(":app")
