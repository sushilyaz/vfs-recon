package com.vfsrecon;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.microsoft.playwright.*;
import com.microsoft.playwright.options.LoadState;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * VFS Network Sniffer — утилита-разведчик.
 *
 * Запускает Chromium-браузер, перехватывает ВСЕ сетевые запросы
 * и сохраняет в структурированный JSON-лог для анализа.
 *
 * Использование:
 *   gradle run
 *   gradle run --args="--proxy host:port:user:pass"
 *   gradle run --args="https://visa.vfsglobal.com/rus/en/gbr/login --proxy host:port:user:pass"
 */
public class VfsNetworkSniffer {

    private static final Logger log = LoggerFactory.getLogger(VfsNetworkSniffer.class);
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private static final List<CapturedRequest> captured = new CopyOnWriteArrayList<>();
    private static final List<String> consoleLogs = new CopyOnWriteArrayList<>();
    private static final AtomicInteger requestCounter = new AtomicInteger(0);

    private static final String DEFAULT_URL = "https://visa.vfsglobal.com/rus/en/fra/login";

    public static void main(String[] args) {
        String startUrl = DEFAULT_URL;
        String proxyString = null;

        for (int i = 0; i < args.length; i++) {
            if ("--proxy".equals(args[i]) && i + 1 < args.length) {
                proxyString = args[++i];
            } else if (!args[i].startsWith("--")) {
                startUrl = args[i];
            }
        }

        log.info("==========================================================");
        log.info("          VFS Network Sniffer v2.0");
        log.info("==========================================================");
        log.info("  1. Сейчас откроется браузер");
        log.info("  2. Работай на сайте вручную:");
        log.info("     Логин -> Анкета -> Проверка слотов");
        log.info("  3. ВСЕ сетевые запросы записываются автоматически");
        log.info("  4. Закрой браузер когда закончишь");
        log.info("  5. Результат: output/");
        log.info("==========================================================");
        log.info("URL: {}", startUrl);
        if (proxyString != null) {
            log.info("Proxy: {}", proxyString.replaceAll(":[^:]+$", ":***"));
        }

        Path outputDir = Path.of("output");
        try {
            Files.createDirectories(outputDir);
        } catch (IOException e) {
            log.error("Не удалось создать директорию output", e);
            return;
        }

        Runtime.getRuntime().addShutdownHook(new Thread(() -> saveResults(outputDir)));

        Playwright playwright = null;
        try {
            playwright = Playwright.create();

            // Парсим прокси: host:port:user:pass
            String[] proxyParts = null;
            if (proxyString != null) {
                String remaining = proxyString;
                if (remaining.contains("://")) {
                    remaining = remaining.substring(remaining.indexOf("://") + 3);
                }
                proxyParts = remaining.split(":", 4);
            }

            BrowserContext context;
            Browser browser = null;

            if (proxyParts != null && proxyParts.length >= 4) {
                // Authenticated proxy: используем Chrome-расширение + persistent context
                // Это единственный способ, который работает с residential HTTP-прокси в Chromium
                Path extDir = ProxyExtension.create(
                        proxyParts[0],
                        Integer.parseInt(proxyParts[1]),
                        proxyParts[2],
                        proxyParts[3]);

                Path profileDir = Path.of(System.getProperty("java.io.tmpdir"), "vfs_sniffer_profile");
                Files.createDirectories(profileDir);

                context = playwright.chromium().launchPersistentContext(
                        profileDir,
                        new BrowserType.LaunchPersistentContextOptions()
                                .setHeadless(false)
                                .setViewportSize(1440, 900)
                                .setLocale("ru-RU")
                                .setTimezoneId("Europe/Moscow")
                                .setUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
                                        "AppleWebKit/537.36 (KHTML, like Gecko) " +
                                        "Chrome/131.0.0.0 Safari/537.36")
                                .setArgs(List.of(
                                        "--disable-blink-features=AutomationControlled",
                                        "--disable-features=IsolateOrigins,site-per-process",
                                        "--window-size=1440,900",
                                        "--disable-extensions-except=" + extDir.toAbsolutePath(),
                                        "--load-extension=" + extDir.toAbsolutePath()
                                ))
                );
                log.info("Браузер запущен с proxy-расширением");
            } else {
                // Без прокси или прокси без аутентификации
                BrowserType.LaunchOptions launchOpts = new BrowserType.LaunchOptions()
                        .setHeadless(false)
                        .setSlowMo(0)
                        .setArgs(List.of(
                                "--disable-blink-features=AutomationControlled",
                                "--disable-features=IsolateOrigins,site-per-process",
                                "--window-size=1440,900"
                        ));

                if (proxyParts != null && proxyParts.length >= 2) {
                    launchOpts.setProxy(new com.microsoft.playwright.options.Proxy(
                            "http://" + proxyParts[0] + ":" + proxyParts[1]));
                }

                browser = playwright.chromium().launch(launchOpts);
                context = browser.newContext(new Browser.NewContextOptions()
                        .setViewportSize(1440, 900)
                        .setLocale("ru-RU")
                        .setTimezoneId("Europe/Moscow")
                        .setUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
                                "AppleWebKit/537.36 (KHTML, like Gecko) " +
                                "Chrome/131.0.0.0 Safari/537.36"));
            }

            // Anti-detection
            context.addInitScript("" +
                    "Object.defineProperty(navigator, 'webdriver', { get: () => undefined });\n" +
                    "window.chrome = { runtime: {} };\n" +
                    "Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3, 4, 5] });\n" +
                    "Object.defineProperty(navigator, 'languages', { get: () => ['ru-RU', 'ru', 'en-US', 'en'] });\n"
            );

            // Используем существующую страницу (persistent context создаёт одну) или новую
            Page page = context.pages().isEmpty() ? context.newPage() : context.pages().get(0);

            // === ПЕРЕХВАТ ЗАПРОСОВ ===

            page.onRequest(request -> {
                int num = requestCounter.incrementAndGet();
                String resourceType = request.resourceType();

                CapturedRequest cap = new CapturedRequest();
                cap.number = num;
                cap.timestamp = Instant.now().toString();
                cap.method = request.method();
                cap.url = request.url();
                cap.resourceType = resourceType;
                cap.requestHeaders = request.headers();

                String postData = request.postData();
                if (postData != null && !postData.isEmpty()) {
                    cap.requestBody = postData;
                }

                captured.add(cap);

                if (isApiCall(resourceType, request.url())) {
                    log.info("[API] #{} {} {} {}", num, request.method(), shortenUrl(request.url()), resourceType);
                    if (postData != null && postData.length() < 2000) {
                        log.info("   Body: {}", postData);
                    }
                    Map<String, String> headers = request.headers();
                    if (headers.containsKey("authorization")) {
                        String auth = headers.get("authorization");
                        log.info("   Authorization: {}...",
                                auth.substring(0, Math.min(30, auth.length())));
                    }
                }
            });

            page.onResponse(response -> {
                String url = response.url();
                int status = response.status();
                String resourceType = response.request().resourceType();

                CapturedRequest cap = findByUrl(url, response.request().method());
                if (cap != null) {
                    cap.status = status;
                    cap.statusText = response.statusText();
                    cap.responseHeaders = response.headers();

                    if (isApiCall(resourceType, url) || "document".equals(resourceType)) {
                        try {
                            String body = response.text();
                            if (body.length() <= 50_000) {
                                cap.responseBody = body;
                            } else {
                                cap.responseBody = body.substring(0, 2000) +
                                        "\n\n... [TRUNCATED, total " + body.length() + " chars]";
                            }
                        } catch (Exception e) {
                            cap.responseBody = "[binary or error: " + e.getMessage() + "]";
                        }
                    }

                    Map<String, String> respHeaders = response.headers();
                    if (respHeaders.containsKey("set-cookie")) {
                        cap.hasCookies = true;
                        if (respHeaders.get("set-cookie").contains("cf_clearance")) {
                            log.info("   cf_clearance COOKIE обнаружена!");
                        }
                    }

                    if (isApiCall(resourceType, url)) {
                        String statusMark = status >= 200 && status < 300 ? "OK" :
                                status >= 300 && status < 400 ? "REDIRECT" : "ERROR";
                        log.info("   #{} <- {} {} ({})", cap.number, status, statusMark,
                                contentLength(cap.responseBody));
                    }
                }

                String lowerUrl = url.toLowerCase();
                if (lowerUrl.contains("slot") || lowerUrl.contains("appointment") ||
                        lowerUrl.contains("calendar") || lowerUrl.contains("book") ||
                        lowerUrl.contains("schedule") || lowerUrl.contains("availab")) {
                    log.info("*** SLOT API: {} {} -> {}",
                            response.request().method(), url, status);
                }
            });

            page.onConsoleMessage(msg -> {
                String text = String.format("[%s] %s", msg.type(), msg.text());
                consoleLogs.add(text);
                if ("error".equals(msg.type())) {
                    log.warn("Console error: {}", msg.text());
                }
            });

            page.onPageError(error -> {
                consoleLogs.add("[PAGE_ERROR] " + error);
                log.error("Page error: {}", error);
            });

            page.onDialog(dialog -> {
                log.info("Dialog ({}): {}", dialog.type(), dialog.message());
                dialog.dismiss();
            });

            // === СТАРТ ===

            log.info("Открываю {}...", startUrl);
            page.navigate(startUrl);
            page.waitForLoadState(LoadState.NETWORKIDLE);
            log.info("Страница загружена. Работай в браузере, я записываю ВСЁ.");
            log.info("Перехвачено запросов: {}", requestCounter.get());

            // Ждём закрытия
            CountDownLatch latch = new CountDownLatch(1);
            context.onClose(c -> latch.countDown());
            log.info("Ожидаю закрытия браузера...");
            try {
                latch.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }

            log.info("Браузер закрыт. Всего перехвачено {} запросов.", requestCounter.get());

        } catch (Exception e) {
            log.error("Ошибка: {}", e.getMessage(), e);
        } finally {
            if (playwright != null) {
                try {
                    playwright.close();
                } catch (Exception e) {
                    log.info("Завершение Playwright...");
                }
            }
        }

        saveResults(outputDir);
        log.info("Программа завершена.");
        System.exit(0);
    }

    // === Сохранение результатов ===

    private static void saveResults(Path outputDir) {
        if (captured.isEmpty()) {
            log.info("Нет данных для сохранения.");
            return;
        }

        String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss"));

        writeJson(outputDir.resolve("capture_full_" + timestamp + ".json"), captured);
        log.info("Полный дамп: {} запросов", captured.size());

        List<CapturedRequest> apiCalls = captured.stream()
                .filter(c -> isApiCall(c.resourceType, c.url)).toList();
        writeJson(outputDir.resolve("capture_api_" + timestamp + ".json"), apiCalls);
        log.info("API-вызовы: {} запросов", apiCalls.size());

        List<CapturedRequest> slotCalls = captured.stream()
                .filter(c -> {
                    String u = c.url.toLowerCase();
                    return u.contains("slot") || u.contains("appointment") ||
                            u.contains("calendar") || u.contains("book") ||
                            u.contains("schedule") || u.contains("availab") ||
                            u.contains("time") || u.contains("date");
                }).toList();
        if (!slotCalls.isEmpty()) {
            writeJson(outputDir.resolve("capture_slots_" + timestamp + ".json"), slotCalls);
            log.info("Запросы слотов: {} запросов", slotCalls.size());
        }

        List<CapturedRequest> authCalls = captured.stream()
                .filter(c -> c.requestHeaders != null &&
                        (c.requestHeaders.containsKey("authorization") || c.hasCookies)).toList();
        writeJson(outputDir.resolve("capture_auth_" + timestamp + ".json"), authCalls);
        log.info("Запросы с авторизацией: {} запросов", authCalls.size());

        if (!consoleLogs.isEmpty()) {
            try {
                Files.write(outputDir.resolve("console_" + timestamp + ".txt"),
                        consoleLogs, StandardCharsets.UTF_8);
            } catch (IOException e) {
                log.error("Ошибка записи console-логов", e);
            }
        }

        generateReport(outputDir.resolve("report_" + timestamp + ".txt"), apiCalls, slotCalls);
        log.info("Все файлы сохранены в: {}", outputDir.toAbsolutePath());
    }

    private static void generateReport(Path path, List<CapturedRequest> apiCalls,
                                        List<CapturedRequest> slotCalls) {
        StringBuilder sb = new StringBuilder();
        sb.append("===================================================\n");
        sb.append("  VFS NETWORK SNIFFER — REPORT\n");
        sb.append("  ").append(LocalDateTime.now()).append("\n");
        sb.append("===================================================\n\n");

        sb.append("TOTAL: ").append(captured.size()).append(" requests\n");
        sb.append("  API (XHR/Fetch): ").append(apiCalls.size()).append("\n");
        sb.append("  Slot-related: ").append(slotCalls.size()).append("\n\n");

        sb.append("---------------------------------------------------\n");
        sb.append("UNIQUE API ENDPOINTS:\n");
        sb.append("---------------------------------------------------\n\n");

        Map<String, List<CapturedRequest>> byEndpoint = new LinkedHashMap<>();
        for (CapturedRequest c : apiCalls) {
            String key = c.method + " " + cleanUrl(c.url);
            byEndpoint.computeIfAbsent(key, k -> new ArrayList<>()).add(c);
        }

        byEndpoint.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .forEach(entry -> {
                    List<CapturedRequest> reqs = entry.getValue();
                    CapturedRequest first = reqs.get(0);
                    sb.append(String.format("  %-6s %s\n", first.method, cleanUrl(first.url)));
                    sb.append(String.format("         Calls: %d, Status: %d\n", reqs.size(), first.status));
                    if (first.requestBody != null)
                        sb.append("         Req: ").append(truncate(first.requestBody, 200)).append("\n");
                    if (first.responseBody != null)
                        sb.append("         Res: ").append(truncate(first.responseBody, 300)).append("\n");
                    if (first.requestHeaders != null && first.requestHeaders.containsKey("authorization"))
                        sb.append("         [AUTH] Requires Authorization\n");
                    sb.append("\n");
                });

        if (!slotCalls.isEmpty()) {
            sb.append("---------------------------------------------------\n");
            sb.append("SLOT-RELATED REQUESTS:\n");
            sb.append("---------------------------------------------------\n\n");
            for (CapturedRequest c : slotCalls) {
                sb.append(String.format("  #%d %s %s -> %d\n", c.number, c.method, c.url, c.status));
                if (c.requestBody != null) sb.append("    REQ: ").append(truncate(c.requestBody, 500)).append("\n");
                if (c.responseBody != null) sb.append("    RES: ").append(truncate(c.responseBody, 500)).append("\n");
                sb.append("\n");
            }
        }

        sb.append("---------------------------------------------------\n");
        sb.append("TOKENS AND COOKIES:\n");
        sb.append("---------------------------------------------------\n\n");
        Set<String> foundTokens = new HashSet<>();
        for (CapturedRequest c : captured) {
            if (c.requestHeaders != null && c.requestHeaders.containsKey("authorization")) {
                String auth = c.requestHeaders.get("authorization");
                if (foundTokens.add(auth.substring(0, Math.min(50, auth.length()))))
                    sb.append("  Auth: ").append(truncate(auth, 80)).append("\n");
            }
        }

        try {
            Files.writeString(path, sb.toString(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.error("Ошибка записи отчёта", e);
        }
    }

    // === Утилиты ===

    private static boolean isApiCall(String resourceType, String url) {
        if ("xhr".equals(resourceType) || "fetch".equals(resourceType)) return true;
        String lower = url.toLowerCase();
        return lower.contains("/api/") || lower.contains("/graphql") ||
                lower.contains(".json") || lower.contains("/v1/") || lower.contains("/v2/");
    }

    private static CapturedRequest findByUrl(String url, String method) {
        for (int i = captured.size() - 1; i >= 0; i--) {
            CapturedRequest c = captured.get(i);
            if (c.url.equals(url) && c.method.equals(method) && c.status == 0) return c;
        }
        return null;
    }

    private static String shortenUrl(String url) {
        if (url.length() <= 100) return url;
        int q = url.indexOf('?');
        return q > 0 ? url.substring(0, q) + "?..." : url.substring(0, 100) + "...";
    }

    private static String cleanUrl(String url) {
        int q = url.indexOf('?');
        return q > 0 ? url.substring(0, q) : url;
    }

    private static String contentLength(String body) {
        return body == null ? "no body" : body.length() + " chars";
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    private static void writeJson(Path path, Object data) {
        try {
            Files.writeString(path, GSON.toJson(data), StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.error("Ошибка записи JSON: {}", path, e);
        }
    }

    // === Модель данных ===

    static class CapturedRequest {
        int number;
        String timestamp;
        String method;
        String url;
        String resourceType;
        int status;
        String statusText;
        Map<String, String> requestHeaders;
        String requestBody;
        Map<String, String> responseHeaders;
        String responseBody;
        boolean hasCookies;
    }
}
