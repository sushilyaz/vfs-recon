package com.vfsrecon;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Генерирует Chrome-расширение (Manifest V3) для аутентификации прокси.
 *
 * Chromium не умеет работать с authenticated HTTP-прокси напрямую.
 * Расширение перехватывает onAuthRequired и отвечает логином/паролем.
 */
public class ProxyExtension {

    private static final Logger log = LoggerFactory.getLogger(ProxyExtension.class);

    /**
     * Создаёт временную директорию с расширением для proxy-аутентификации.
     *
     * @param host     хост прокси (например, ultra.marsproxies.com)
     * @param port     порт прокси
     * @param username логин прокси
     * @param password пароль прокси
     * @return путь к директории расширения (для --load-extension)
     */
    public static Path create(String host, int port, String username, String password) throws IOException {
        Path dir = Files.createTempDirectory("proxy_auth_ext_");

        String manifest = "{\n" +
                "  \"name\": \"Proxy Auth\",\n" +
                "  \"version\": \"1.0.0\",\n" +
                "  \"manifest_version\": 3,\n" +
                "  \"permissions\": [\"proxy\", \"storage\", \"webRequest\", \"webRequestAuthProvider\"],\n" +
                "  \"host_permissions\": [\"<all_urls>\"],\n" +
                "  \"background\": { \"service_worker\": \"background.js\" }\n" +
                "}";

        // Экранируем спецсимволы в строках для JS
        String jsHost = host.replace("\\", "\\\\").replace("\"", "\\\"");
        String jsUser = username.replace("\\", "\\\\").replace("\"", "\\\"");
        String jsPass = password.replace("\\", "\\\\").replace("\"", "\\\"");

        String background = "chrome.runtime.onInstalled.addListener(() => {\n" +
                "  chrome.proxy.settings.set({\n" +
                "    value: {\n" +
                "      mode: \"fixed_servers\",\n" +
                "      rules: {\n" +
                "        singleProxy: { scheme: \"http\", host: \"" + jsHost + "\", port: " + port + " },\n" +
                "        bypassList: [\"localhost\", \"127.0.0.1\"]\n" +
                "      }\n" +
                "    },\n" +
                "    scope: \"regular\"\n" +
                "  }, () => {});\n" +
                "});\n" +
                "\n" +
                "chrome.webRequest.onAuthRequired.addListener(\n" +
                "  (details) => ({\n" +
                "    authCredentials: {\n" +
                "      username: \"" + jsUser + "\",\n" +
                "      password: \"" + jsPass + "\"\n" +
                "    }\n" +
                "  }),\n" +
                "  { urls: [\"<all_urls>\"] },\n" +
                "  [\"blocking\"]\n" +
                ");\n";

        Files.writeString(dir.resolve("manifest.json"), manifest);
        Files.writeString(dir.resolve("background.js"), background);

        log.info("Proxy-расширение создано: {}", dir);
        return dir;
    }
}
