subprojects {
    repositories {
        mavenCentral()
    }

    plugins.withType<JavaPlugin> {
        tasks.withType<JavaCompile>().configureEach {
            options.release = 21
            options.encoding = "UTF-8"
            options.compilerArgs.add("-parameters")
        }
    }
}
