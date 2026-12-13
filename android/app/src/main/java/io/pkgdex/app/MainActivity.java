package io.pkgdex.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import mobile.Mobile;

public class MainActivity extends Activity {

    private static final int REQ_IMPORT_FILE = 1001;
    private static final String PREFS_NAME = "pkgdex_prefs";
    private static final String KEY_SEEDED = "seeded_v3";

    private static final String[] PLATFORMS = {"", "android", "windows", "linux", "macos"};
    private static final String[] PLATFORM_LABELS = {"全部平台", "Android", "Windows", "Linux", "macOS"};

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicInteger searchSeq = new AtomicInteger(0);

    private EditText etQuery;
    private Button btnSearch;
    private Spinner spPlatform;
    private CheckBox cbCheck;
    private TextView tvStatus;
    private ListView lvResults;

    private final List<ResultItem> items = new ArrayList<>();
    private ResultAdapter adapter;

    private File rulesDir;
    private File catalogsDir;
    private File feedsFile;
    private File cacheDir;
    private boolean searching = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        applySystemBarInsets(findViewById(R.id.rootContainer));

        rulesDir = new File(getFilesDir(), "rules");
        catalogsDir = new File(getFilesDir(), "catalogs");
        feedsFile = new File(getFilesDir(), "feeds.json");
        cacheDir = new File(getCacheDir(), "pkgdex-cache");
        seedDefaultAssetsOnce();

        TextView tvHeader = findViewById(R.id.tvHeader);
        tvHeader.setText("pkgdex " + Mobile.version());

        etQuery = findViewById(R.id.etQuery);
        btnSearch = findViewById(R.id.btnSearch);
        spPlatform = findViewById(R.id.spPlatform);
        cbCheck = findViewById(R.id.cbCheck);
        tvStatus = findViewById(R.id.tvStatus);
        lvResults = findViewById(R.id.lvResults);

        ArrayAdapter<String> spAdapter = new ArrayAdapter<>(
                this, android.R.layout.simple_spinner_item, PLATFORM_LABELS);
        spAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spPlatform.setAdapter(spAdapter);

        adapter = new ResultAdapter(this, items);
        lvResults.setAdapter(adapter);
        lvResults.setOnItemClickListener((parent, view, position, id) -> {
            if (position >= 0 && position < items.size()) {
                showItemDialog(items.get(position));
            }
        });

        btnSearch.setOnClickListener(v -> {
            if (searching) {
                cancelActiveSearch();
            } else {
                triggerSearch();
            }
        });
        etQuery.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_SEARCH
                    || (event != null && event.getKeyCode() == KeyEvent.KEYCODE_ENTER
                    && event.getAction() == KeyEvent.ACTION_DOWN)) {
                triggerSearch();
                return true;
            }
            return false;
        });

        findViewById(R.id.btnImport).setOnClickListener(v -> openImportPicker());
        findViewById(R.id.btnRules).setOnClickListener(v -> showSourcesDialog());

        updateIdleStatus();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        Mobile.cancelSearch();
        executor.shutdownNow();
    }

    private void applySystemBarInsets(View root) {
        final int padL = root.getPaddingLeft();
        final int padT = root.getPaddingTop();
        final int padR = root.getPaddingRight();
        final int padB = root.getPaddingBottom();
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
                v.setPadding(padL + bars.left, padT + bars.top, padR + bars.right, padB + bars.bottom);
            } else {
                v.setPadding(
                        padL + insets.getSystemWindowInsetLeft(),
                        padT + insets.getSystemWindowInsetTop(),
                        padR + insets.getSystemWindowInsetRight(),
                        padB + insets.getSystemWindowInsetBottom()
                );
            }
            return insets;
        });
        root.requestApplyInsets();
    }

    private void hideKeyboard() {
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null && etQuery != null) {
            imm.hideSoftInputFromWindow(etQuery.getWindowToken(), 0);
        }
    }

    private void setSearchingState(boolean active) {
        searching = active;
        btnSearch.setText(active ? "取消" : getString(R.string.btn_search));
    }

    private void cancelActiveSearch() {
        searchSeq.incrementAndGet();
        Mobile.cancelSearch();
        setSearchingState(false);
        tvStatus.setText("已取消搜索");
    }

    private void seedDefaultAssetsOnce() {
        if (!rulesDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            rulesDir.mkdirs();
        }
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        if (prefs.getBoolean(KEY_SEEDED, false)) {
            return;
        }
        try {
            String[] bundled = getAssets().list("rules");
            if (bundled != null) {
                for (String name : bundled) {
                    File dst = new File(rulesDir, name);
                    if (!dst.exists()) {
                        try (InputStream in = getAssets().open("rules/" + name);
                             OutputStream out = new FileOutputStream(dst)) {
                            copyStream(in, out);
                        }
                    }
                }
            }
            prefs.edit().putBoolean(KEY_SEEDED, true).apply();
        } catch (Exception ignored) {
        }
    }

    private void updateIdleStatus() {
        int ruleCount = listRuleFiles().size();
        int feedCount = countFeedsQuietly();
        if (feedCount > 0) {
            tvStatus.setText(String.format(Locale.ROOT, "已加载 %d 条规则 · %d 个订阅", ruleCount, feedCount));
        } else {
            tvStatus.setText(String.format(Locale.ROOT, "已加载 %d 条规则", ruleCount));
        }
    }

    private int countFeedsQuietly() {
        if (!feedsFile.exists() || feedsFile.length() == 0) {
            return 0;
        }
        try {
            return Mobile.validateFeeds(feedsFile.getAbsolutePath());
        } catch (Exception ignored) {
            return 0;
        }
    }

    private void triggerSearch() {
        final String query = etQuery.getText().toString().trim();
        if (query.isEmpty()) {
            toast("请输入搜索关键词");
            return;
        }
        hideKeyboard();

        final String platform = PLATFORMS[spPlatform.getSelectedItemPosition()];
        final boolean checkLinks = cbCheck.isChecked();
        final int seq = searchSeq.incrementAndGet();

        Mobile.cancelSearch();
        setSearchingState(true);
        tvStatus.setText(checkLinks ? "正在搜索并验活..." : "正在搜索...");

        executor.execute(() -> {
            try {
                String jsonStr = Mobile.search(
                        rulesDir.getAbsolutePath(),
                        feedsFile.exists() ? feedsFile.getAbsolutePath() : "",
                        cacheDir.getAbsolutePath(),
                        query,
                        platform,
                        30,
                        25,
                        checkLinks
                );
                ParsedReport parsed = parseReport(jsonStr);
                mainHandler.post(() -> {
                    if (seq != searchSeq.get()) {
                        return;
                    }
                    setSearchingState(false);
                    items.clear();
                    items.addAll(parsed.items);
                    adapter.notifyDataSetChanged();
                    tvStatus.setText(parsed.statusLine);
                });
            } catch (Exception e) {
                final String msg = e.getMessage() != null ? e.getMessage() : e.toString();
                mainHandler.post(() -> {
                    if (seq != searchSeq.get()) {
                        return;
                    }
                    setSearchingState(false);
                    tvStatus.setText("搜索失败: " + msg);
                });
            }
        });
    }

    private void openImportPicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, REQ_IMPORT_FILE);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_IMPORT_FILE || resultCode != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        String name = resolveFileName(uri);
        String lower = name.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".yaml") && !lower.endsWith(".yml") && !lower.endsWith(".json") && !lower.endsWith(".json.gz")) {
            toast("仅支持导入 .yaml / .yml 规则或 .json / .json.gz 订阅/索引");
            return;
        }

        if (lower.endsWith(".json") || lower.endsWith(".json.gz")) {
            importJsonFile(uri, name);
        } else {
            importYamlRule(uri, name);
        }
        updateIdleStatus();
    }

    private void importYamlRule(Uri uri, String name) {
        if (!rulesDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            rulesDir.mkdirs();
        }
        String safeName = new File(name).getName().replaceAll("[^A-Za-z0-9._-]", "_");
        File target = new File(rulesDir, safeName);
        File backup = null;
        if (target.exists()) {
            backup = new File(getCacheDir(), "import-backup.tmp");
            copyFileQuietly(target, backup);
        }

        try (InputStream in = getContentResolver().openInputStream(uri);
             OutputStream out = new FileOutputStream(target)) {
            if (in == null) {
                throw new IllegalStateException("无法读取所选文件");
            }
            copyStream(in, out);
        } catch (Exception e) {
            restoreBackup(backup, target);
            toast("导入失败: " + e.getMessage());
            cleanupFile(backup);
            return;
        }

        try {
            Mobile.validateRules(rulesDir.getAbsolutePath());
            toast("已导入并校验通过: " + target.getName());
        } catch (Exception e) {
            cleanupFile(target);
            restoreBackup(backup, target);
            new AlertDialog.Builder(this)
                    .setTitle("规则校验失败")
                    .setMessage(e.getMessage())
                    .setPositiveButton("确定", null)
                    .show();
        } finally {
            cleanupFile(backup);
        }
    }

    private void importJsonFile(Uri uri, String name) {
        File staged = new File(getCacheDir(), "import-staged.json");
        try (InputStream in = getContentResolver().openInputStream(uri);
             OutputStream out = new FileOutputStream(staged)) {
            if (in == null) {
                throw new IllegalStateException("无法读取所选文件");
            }
            copyStream(in, out);
        } catch (Exception e) {
            cleanupFile(staged);
            toast("导入失败: " + e.getMessage());
            return;
        }

        // 1. Try as feeds.json subscription list
        try {
            int cnt = Mobile.validateFeeds(staged.getAbsolutePath());
            if (cnt > 0) {
                moveAtomic(staged, feedsFile);
                toast("已导入订阅列表: " + cnt + " 个订阅");
                return;
            }
        } catch (Exception ignored) {
        }

        // 2. Fall back to standalone static catalog JSON (Hydra / schema=1)
        try {
            String catalogName = Mobile.validateCatalog(staged.getAbsolutePath());
            if (!catalogsDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                catalogsDir.mkdirs();
            }
            String safeName = new File(name).getName().replaceAll("[^A-Za-z0-9._-]", "_");
            File dst = new File(catalogsDir, safeName);
            moveAtomic(staged, dst);
            String label = !catalogName.isEmpty() ? catalogName : safeName.replaceFirst("(?i)\\.json(\\.gz)?$", "");
            String id = label.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_-]", "-");
            if (id.isEmpty()) {
                id = "local-catalog";
            }
            appendFeedSource(id, label, dst.getAbsolutePath());
        } catch (Exception e) {
            cleanupFile(staged);
            new AlertDialog.Builder(this)
                    .setTitle("JSON 校验失败")
                    .setMessage("既不是有效的 feeds.json 订阅列表，也不是有效的静态索引目录：\n" + e.getMessage())
                    .setPositiveButton("确定", null)
                    .show();
        }
    }

    private void showSourcesDialog() {
        List<File> files = listRuleFiles();
        List<String> labels = new ArrayList<>();
        for (File f : files) {
            labels.add("[规则] " + f.getName());
        }
        if (feedsFile.exists()) {
            labels.add("[订阅] feeds.json (" + countFeedsQuietly() + ")");
        }

        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle("信源管理（点击条目可删除）")
                .setPositiveButton("添加订阅/规则URL", (d, w) -> showAddSourceChooser())
                .setNegativeButton("关闭", null);

        if (labels.isEmpty()) {
            builder.setMessage("暂无规则或订阅，可点击「添加订阅URL」或右上角「导入」。");
        } else {
            builder.setItems(labels.toArray(new String[0]), (dialog, which) -> {
                final File target = (which < files.size()) ? files.get(which) : feedsFile;
                new AlertDialog.Builder(this)
                        .setTitle("删除确认")
                        .setMessage("确定删除 " + target.getName() + " ？")
                        .setPositiveButton("删除", (d, w) -> {
                            cleanupFile(target);
                            if (target.equals(feedsFile) && catalogsDir.exists()) {
                                File[] orphaned = catalogsDir.listFiles();
                                if (orphaned != null) {
                                    for (File cf : orphaned) {
                                        cleanupFile(cf);
                                    }
                                }
                            }
                            updateIdleStatus();
                            toast("已删除 " + target.getName());
                        })
                        .setNegativeButton("取消", null)
                        .show();
            });
            builder.setNeutralButton("校验规则", (d, w) -> {
                try {
                    String res = Mobile.validateRules(rulesDir.getAbsolutePath());
                    JSONObject obj = new JSONObject(res);
                    toast("校验通过: " + obj.optInt("count") + " 条规则");
                } catch (Exception e) {
                    new AlertDialog.Builder(this)
                            .setTitle("校验失败")
                            .setMessage(e.getMessage())
                            .setPositiveButton("确定", null)
                            .show();
                }
            });
        }
        builder.show();
    }

    private void showAddSourceChooser() {
        String[] opts = {"添加 JSON / RSS / Atom 订阅 URL", "在线同步 YAML 规则 / 清单 URL", "重置信源熔断状态"};
        new AlertDialog.Builder(this)
                .setTitle("添加或维护信源")
                .setItems(opts, (d, which) -> {
                    if (which == 0) {
                        showAddFeedUrlDialog();
                    } else if (which == 1) {
                        showSyncRuleUrlDialog();
                    } else {
                        try {
                            Mobile.resetBreaker(cacheDir.getAbsolutePath(), "");
                            toast("已重置全部熔断状态");
                        } catch (Exception e) {
                            toast("重置失败: " + e.getMessage());
                        }
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void showSyncRuleUrlDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad / 2, pad, 0);

        EditText etUrl = new EditText(this);
        etUrl.setHint("YAML 规则或 JSON 规则清单链接（https://...）");
        etUrl.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        etUrl.setSingleLine(true);
        box.addView(etUrl);

        new AlertDialog.Builder(this)
                .setTitle("在线同步规则")
                .setView(box)
                .setPositiveButton("同步", (d, w) -> {
                    String url = etUrl.getText().toString().trim();
                    String low = url.toLowerCase(Locale.ROOT);
                    if (!low.startsWith("http://") && !low.startsWith("https://")) {
                        toast("请输入有效的 http:// 或 https:// 链接");
                        return;
                    }
                    tvStatus.setText("正在同步规则...");
                    executor.execute(() -> {
                        try {
                            String resJson = Mobile.syncRules(url, rulesDir.getAbsolutePath(), 30);
                            JSONObject obj = new JSONObject(resJson);
                            JSONArray saved = obj.optJSONArray("saved");
                            int cnt = saved != null ? saved.length() : 0;
                            mainHandler.post(() -> {
                                updateIdleStatus();
                                toast("已同步并校验通过 " + cnt + " 条规则");
                            });
                        } catch (Exception e) {
                            final String msg = e.getMessage() != null ? e.getMessage() : e.toString();
                            mainHandler.post(() -> {
                                updateIdleStatus();
                                new AlertDialog.Builder(MainActivity.this)
                                        .setTitle("同步失败")
                                        .setMessage(msg)
                                        .setPositiveButton("确定", null)
                                        .show();
                            });
                        }
                    });
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void showAddFeedUrlDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad / 2, pad, 0);

        EditText etName = new EditText(this);
        etName.setHint("订阅名称（如 hydra-feed）");
        etName.setSingleLine(true);

        EditText etUrl = new EditText(this);
        etUrl.setHint("JSON / RSS / Atom 订阅链接（https://...）");
        etUrl.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        etUrl.setSingleLine(true);

        box.addView(etName);
        box.addView(etUrl);

        new AlertDialog.Builder(this)
                .setTitle("添加 JSON / RSS 订阅")
                .setView(box)
                .setPositiveButton("添加", (d, w) -> {
                    String name = etName.getText().toString().trim();
                    String url = etUrl.getText().toString().trim();
                    String lowUrl = url.toLowerCase(Locale.ROOT);
                    if (!lowUrl.startsWith("http://") && !lowUrl.startsWith("https://")) {
                        toast("请输入有效的 http:// 或 https:// 链接");
                        return;
                    }
                    if (name.isEmpty()) {
                        name = "feed-" + (System.currentTimeMillis() % 10000);
                    }
                    String id = name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_-]", "-");
                    if (id.isEmpty()) {
                        id = "feed";
                    }
                    appendFeedSource(id, name, url);
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void appendFeedSource(String id, String name, String url) {
        try {
            JSONArray arr = new JSONArray();
            if (feedsFile.exists() && feedsFile.length() > 0) {
                arr = new JSONArray(readFileText(feedsFile));
            }
            for (int i = 0; i < arr.length(); i++) {
                JSONObject existing = arr.optJSONObject(i);
                if (existing != null && url.equals(existing.optString("url"))) {
                    toast("该订阅已存在");
                    return;
                }
            }
            JSONObject obj = new JSONObject();
            obj.put("id", id);
            obj.put("name", name);
            obj.put("url", url);
            obj.put("cache_ttl", "6h");
            arr.put(obj);

            File tmpFile = new File(getCacheDir(), "feeds-write.tmp");
            try (OutputStream out = new FileOutputStream(tmpFile)) {
                out.write(arr.toString(2).getBytes(StandardCharsets.UTF_8));
            }
            int cnt = Mobile.validateFeeds(tmpFile.getAbsolutePath());
            moveAtomic(tmpFile, feedsFile);
            updateIdleStatus();
            toast("已添加订阅（当前共 " + cnt + " 个）");
        } catch (Exception e) {
            toast("保存订阅失败: " + e.getMessage());
        }
    }

    private void showItemDialog(ResultItem it) {
        StringBuilder sb = new StringBuilder();
        if (!it.version.isEmpty()) {
            sb.append("版本: ").append(it.version).append('\n');
        }
        if (!it.sizeText.isEmpty()) {
            sb.append("大小: ").append(it.sizeText).append('\n');
        }
        if (!it.date.isEmpty()) {
            sb.append("日期: ").append(it.date).append('\n');
        }
        if (!it.sources.isEmpty()) {
            sb.append("来源: ").append(it.sources).append('\n');
        }
        if (!it.sha256.isEmpty()) {
            sb.append("SHA256: ").append(it.sha256).append('\n');
        }
        if (!it.description.isEmpty()) {
            sb.append('\n').append(it.description).append('\n');
        }
        if (!it.links.isEmpty()) {
            sb.append("\n链接:\n");
            for (String u : it.links) {
                sb.append("• ").append(u).append('\n');
            }
        }

        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(it.title)
                .setMessage(sb.toString().trim())
                .setNegativeButton("关闭", null);

        if (!it.links.isEmpty()) {
            builder.setPositiveButton("打开/下载", (d, w) -> showLinkActionPicker(it.links));
            builder.setNeutralButton("复制链接", (d, w) -> chooseLinkAndAct(it.links, 1));
        }
        builder.show();
    }

    private void showLinkActionPicker(List<String> links) {
        String[] actions = {"浏览器打开", "系统下载管理器下载", "复制链接"};
        new AlertDialog.Builder(this)
                .setTitle("选择操作")
                .setItems(actions, (d, which) -> chooseLinkAndAct(links, which == 0 ? 0 : (which == 1 ? 2 : 1)))
                .setNegativeButton("取消", null)
                .show();
    }

    private void chooseLinkAndAct(List<String> links, int action) {
        if (links.size() == 1) {
            performLinkAction(links.get(0), action);
            return;
        }
        String title = action == 0 ? "选择要打开的链接" : (action == 2 ? "选择要下载的链接" : "选择要复制的链接");
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setItems(links.toArray(new String[0]), (d, which) -> performLinkAction(links.get(which), action))
                .setNegativeButton("取消", null)
                .show();
    }

    private void performLinkAction(String link, int action) {
        String low = link.toLowerCase(Locale.ROOT);
        if (action == 0) {
            if (!low.startsWith("http://") && !low.startsWith("https://") && !low.startsWith("magnet:")) {
                toast("不支持打开该协议链接");
                return;
            }
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(link)));
            } catch (Exception e) {
                toast("无法打开链接: " + e.getMessage());
            }
        } else if (action == 2) {
            if (!low.startsWith("http://") && !low.startsWith("https://")) {
                toast("仅 http/https 链接支持系统下载");
                return;
            }
            try {
                DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                if (dm == null) {
                    toast("系统下载服务不可用");
                    return;
                }
                Uri uri = Uri.parse(link);
                String fname = uri.getLastPathSegment();
                if (fname != null) {
                    fname = fname.replaceAll("[^A-Za-z0-9._-]", "_").replaceAll("^\\.+", "");
                }
                if (fname == null || fname.isEmpty()) {
                    fname = "pkgdex-download.bin";
                }
                DownloadManager.Request req = new DownloadManager.Request(uri);
                req.setTitle(fname);
                req.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                try {
                    req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fname);
                } catch (SecurityException se) {
                    req.setDestinationInExternalFilesDir(this, Environment.DIRECTORY_DOWNLOADS, fname);
                }
                dm.enqueue(req);
                toast("已加入系统下载队列: " + fname);
            } catch (Exception e) {
                toast("下载启动失败: " + e.getMessage());
            }
        } else {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("pkgdex", link));
                toast("已复制链接");
            }
        }
    }

    private List<File> listRuleFiles() {
        File[] arr = rulesDir.listFiles((dir, name) -> {
            String low = name.toLowerCase(Locale.ROOT);
            return low.endsWith(".yaml") || low.endsWith(".yml");
        });
        if (arr == null) {
            return new ArrayList<>();
        }
        Arrays.sort(arr);
        return Arrays.asList(arr);
    }

    private String resolveFileName(Uri uri) {
        String result = "imported.yaml";
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String n = c.getString(idx);
                    if (n != null && !n.trim().isEmpty()) {
                        result = n.trim();
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return result;
    }

    private static String readFileText(File f) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (InputStream in = new FileInputStream(f)) {
            copyStream(in, baos);
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void copyStream(InputStream in, OutputStream out) throws Exception {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
    }

    private static void copyFileQuietly(File src, File dst) {
        try (InputStream in = new FileInputStream(src);
             OutputStream out = new FileOutputStream(dst)) {
            copyStream(in, out);
        } catch (Exception ignored) {
        }
    }

    private static void moveAtomic(File src, File dst) throws Exception {
        if (!src.renameTo(dst)) {
            try (InputStream in = new FileInputStream(src);
                 OutputStream out = new FileOutputStream(dst)) {
                copyStream(in, out);
            }
            cleanupFile(src);
        }
    }

    private static void restoreBackup(File backup, File target) {
        if (backup != null && backup.exists()) {
            copyFileQuietly(backup, target);
        }
    }

    private static void cleanupFile(File f) {
        if (f != null && f.exists()) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    private static ParsedReport parseReport(String jsonStr) throws Exception {
        JSONObject root = new JSONObject(jsonStr);
        JSONArray arr = root.optJSONArray("items");
        List<ResultItem> list = new ArrayList<>();
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                ResultItem it = new ResultItem();
                it.title = o.optString("title", "");
                if (o.optBoolean("stale", false)) {
                    it.title += " [stale]";
                }
                it.version = o.optString("version", "");
                it.description = o.optString("description", "");
                it.sha256 = o.optString("sha256", "");
                long sz = o.optLong("size_bytes", 0);
                it.sizeText = sz > 0 ? formatBytes(sz) : o.optString("size_raw", "");
                String pub = o.optString("published_at", "");
                it.date = pub.length() >= 10 ? pub.substring(0, 10) : pub;
                it.sources = joinJsonStrings(o.optJSONArray("sources"));
                if (it.sources.isEmpty()) {
                    it.sources = o.optString("source_id", "");
                }

                JSONArray uris = o.optJSONArray("uris");
                if (uris != null) {
                    for (int j = 0; j < uris.length(); j++) {
                        String u = uris.optString(j, "");
                        if (!u.isEmpty() && !it.links.contains(u)) {
                            it.links.add(u);
                        }
                    }
                }
                String pageUrl = o.optString("page_url", "");
                if (!pageUrl.isEmpty() && !it.links.contains(pageUrl)) {
                    it.links.add(pageUrl);
                }
                list.add(it);
            }
        }

        int dropped = root.optInt("dropped_dead", 0);
        JSONArray warns = root.optJSONArray("warnings");
        JSONArray errs = root.optJSONArray("errors");
        int warnCnt = warns != null ? warns.length() : 0;
        int errCnt = errs != null ? errs.length() : 0;

        StringBuilder status = new StringBuilder();
        status.append("共 ").append(list.size()).append(" 条结果");
        if (dropped > 0) {
            status.append(" · 过滤死链 ").append(dropped);
        }
        if (warnCnt > 0) {
            status.append(" · 警告 ").append(warnCnt);
        }
        if (errCnt > 0) {
            status.append(" · 失败源 ").append(errCnt);
            JSONObject firstErr = errs.optJSONObject(0);
            if (firstErr != null) {
                status.append(" (").append(firstErr.optString("source_id")).append(": ")
                        .append(firstErr.optString("error")).append(')');
            }
        }
        return new ParsedReport(list, status.toString());
    }

    private static String joinJsonStrings(JSONArray arr) {
        if (arr == null || arr.length() == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < arr.length(); i++) {
            String s = arr.optString(i, "");
            if (!s.isEmpty()) {
                if (sb.length() > 0) {
                    sb.append(", ");
                }
                sb.append(s);
            }
        }
        return sb.toString();
    }

    private static String formatBytes(long n) {
        if (n < 1024) {
            return n + " B";
        }
        double v = n;
        String[] units = {"B", "KiB", "MiB", "GiB", "TiB"};
        int idx = 0;
        while (v >= 1024.0 && idx < units.length - 1) {
            v /= 1024.0;
            idx++;
        }
        return String.format(Locale.ROOT, "%.1f %s", v, units[idx]);
    }

    private static final class ParsedReport {
        final List<ResultItem> items;
        final String statusLine;

        ParsedReport(List<ResultItem> items, String statusLine) {
            this.items = items;
            this.statusLine = statusLine;
        }
    }

    private static final class ResultItem {
        String title = "";
        String version = "";
        String description = "";
        String sizeText = "";
        String date = "";
        String sources = "";
        String sha256 = "";
        final List<String> links = new ArrayList<>();
    }

    private static final class ResultAdapter extends ArrayAdapter<ResultItem> {
        ResultAdapter(Context ctx, List<ResultItem> data) {
            super(ctx, 0, data);
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            View v = convertView;
            if (v == null) {
                v = LayoutInflater.from(getContext()).inflate(R.layout.item_result, parent, false);
            }
            ResultItem it = getItem(position);
            if (it == null) {
                return v;
            }
            TextView tvTitle = v.findViewById(R.id.tvTitle);
            TextView tvMeta = v.findViewById(R.id.tvMeta);
            TextView tvLink = v.findViewById(R.id.tvLink);

            tvTitle.setText(it.title);

            List<String> parts = new ArrayList<>();
            if (!it.version.isEmpty()) {
                parts.add("v" + it.version);
            }
            if (!it.sizeText.isEmpty()) {
                parts.add(it.sizeText);
            }
            if (!it.date.isEmpty()) {
                parts.add(it.date);
            }
            if (!it.sources.isEmpty()) {
                parts.add(it.sources);
            }
            StringBuilder meta = new StringBuilder();
            for (int i = 0; i < parts.size(); i++) {
                if (i > 0) {
                    meta.append(" · ");
                }
                meta.append(parts.get(i));
            }
            tvMeta.setText(meta.toString());
            tvLink.setText(it.links.isEmpty() ? "-" : it.links.get(0));
            return v;
        }
    }
}
