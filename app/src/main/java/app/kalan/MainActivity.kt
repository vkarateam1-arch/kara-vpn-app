package app.kalan

import android.Manifest
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.draw.alpha
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity() {
    private val vm by viewModels<VpnViewModel>()
    private val perm = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) vm.connect() else vm.fail("مجوز VPN داده نشد")
    }
    private val notifPerm = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        // Remember that the system dialog was already shown once. Without this flag every
        // launch re-launched it, and on a "don't ask again" state Android silently returns
        // DENIED forever while the app kept re-prompting on each start.
        try { getSharedPreferences("kalan", 0).edit().putBoolean("notif_asked", true).apply() } catch (_: Throwable) {}
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Install first: everything below is then covered by the uncaught handler too.
        CrashReporter.install(application)
        CrashReporter.note(this, "3-activity-onCreate")
        try {
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                val asked = try { getSharedPreferences("kalan", 0).getBoolean("notif_asked", false) } catch (_: Throwable) { false }
                if (!asked) notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
            // A deep link that arrived before process death is restored by VpnViewModel's own
            // constructor (it seeds pendingLink from prefs), so nothing to do here.
            handleLink(intent)
            // Force the ViewModel now: its constructor loads the native WireGuard library
            // (GoBackend), so a startup failure must surface inside this guard instead of
            // during the first composition, which runs after onCreate has returned.
            val homeVm = vm
            setContent {
                KaraTheme {
                    Home(homeVm) { val i = VpnService.prepare(this); if (i == null) homeVm.connect() else perm.launch(i) }
                }
            }
        } catch (t: Throwable) {
            // A startup failure must never be invisible: report it and keep the
            // stack trace on screen so it can be read without adb.
            CrashReporter.report(this, "MainActivity.onCreate", t)
            showStartupError(t)
        }
    }

    /** Last-resort screen that keeps the exception readable on-device. */
    private fun showStartupError(t: Throwable) {
        try {
            val tv = android.widget.TextView(this)
            tv.text = "KARA VPN — startup error\n\n" + t.stackTraceToString()
            tv.setTextIsSelectable(true)
            tv.setBackgroundColor(0xFF101014.toInt())
            tv.setTextColor(0xFFFF6B6B.toInt())
            tv.setPadding(48, 96, 48, 48)
            tv.textSize = 12f
            setContentView(tv)
        } catch (_: Throwable) {}
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleLink(intent)
    }

    /** vless:// vmess:// trojan:// ss:// hysteria2:// links open the "add server" dialog. */
    private fun handleLink(i: Intent?) {
        if (isFinishing || isDestroyed) return
        val d = i?.data ?: return
        if (d.scheme?.let { it in setOf("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic") } == true) {
            // Deep links are untrusted input from other apps/browsers: cap length
            // before it reaches parsers/storage (real configs are far below this).
            val link = d.toString().take(16_384)
            vm.setPendingLink(link)
        }
    }
}

@Composable
fun Home(vm: VpnViewModel, requestConnect: () -> Unit) {
    // Diagnostics: the app reached its first real frame.
    val homeCtx = LocalContext.current
    LaunchedEffect(Unit) { CrashReporter.note(homeCtx, "5-home-frame") }
    val status by vm.status.collectAsStateWithLifecycle()
    val autoRotating by vm.autoRotating.collectAsStateWithLifecycle()
    val since by vm.since.collectAsStateWithLifecycle()
    val error by vm.error.collectAsStateWithLifecycle()
    val sel by vm.selectedId.collectAsStateWithLifecycle()
    val storedTab by vm.country.collectAsStateWithLifecycle()
    val cards by vm.slotCards.collectAsStateWithLifecycle()
    val scanning by vm.scanningSlots.collectAsStateWithLifecycle()
    val opInfo by vm.operatorInfo.collectAsStateWithLifecycle()
    val speedBusy by vm.speedBusy.collectAsStateWithLifecycle()
    val progress by vm.scanProgress.collectAsStateWithLifecycle()
    val poolReport by vm.poolReport.collectAsStateWithLifecycle()
    val activeId by Engine.active.collectAsStateWithLifecycle()
    val liveDelays by Engine.delays.collectAsStateWithLifecycle()
    val upBps by Engine.up.collectAsStateWithLifecycle()
    val downBps by Engine.down.collectAsStateWithLifecycle()
    val event by Engine.event.collectAsStateWithLifecycle()
    val networkCountry by vm.exitCountries.collectAsStateWithLifecycle()
    val subs by vm.subs.collectAsStateWithLifecycle()
    val subsBusy by vm.subsBusy.collectAsStateWithLifecycle()
    val pendingLink by vm.pendingLink.collectAsStateWithLifecycle()
    val diag by vm.diag.collectAsStateWithLifecycle()
    val diagTitle by vm.diagTitle.collectAsStateWithLifecycle()
    val diagBusy by vm.diagBusy.collectAsStateWithLifecycle()
    val upTotal by Engine.upTotal.collectAsStateWithLifecycle()
    val downTotal by Engine.downTotal.collectAsStateWithLifecycle()
    val ctx = LocalContext.current
    val localFirstOn = PoolRepo.allowUntested(ctx)
    var splashDone by remember { mutableStateOf(false) }
    val slotsReady = cards.any { it.slots.isNotEmpty() }
    LaunchedEffect(slotsReady) {
        delay(if (slotsReady) 1500 else 2600)
        splashDone = true
    }
    // A deep link restored after process death (or one the user dismissed) must not be
    // re-shown on the next launch: drop the persisted copy as soon as the in-memory one
    // is consumed.
    LaunchedEffect(pendingLink) {
        if (pendingLink == null) {
            try { ctx.getSharedPreferences("kalan", 0).edit().remove("pending_link").apply() } catch (_: Throwable) {}
        }
    }

    val announce by vm.announce.collectAsStateWithLifecycle()
    val transportMode by vm.transportMode.collectAsStateWithLifecycle()
    val tabCountries = (COUNTRIES + cards.map { it.country }).distinctBy { it.code }
    val tab = remember(storedTab) { if (storedTab.matches(Regex("^[A-Z]{2}$"))) storedTab else DEFAULT_COUNTRY }
    var showAdd by remember { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    var showDiag by remember { mutableStateOf(false) }
    var diagLeak by remember { mutableStateOf(false) }
    var showSplit by remember { mutableStateOf(false) }
    var showStats by remember { mutableStateOf(false) }
    var showAbout by remember { mutableStateOf(false) }
    var showSubs by remember { mutableStateOf(false) }
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val text = try { ctx.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } } catch (_: Exception) { null }
            if (text == null) vm.fail("خواندن فایل ممکن نشد") else vm.importPool(text)
        }
    }

    LaunchedEffect(tab) { if (tab != storedTab) vm.setCountry(tab) }

    var elapsed by remember { mutableLongStateOf(0L) }
    LaunchedEffect(status, since) {
        while (status == Status.Connected) {
            elapsed = if (since > 0) ((System.currentTimeMillis() - since) / 1000).coerceAtLeast(0) else 0
            delay(1000)
        }
        if (status == Status.Disconnected) elapsed = 0
    }

    val accent = when (status) { Status.Connected -> K.Mint; Status.Connecting -> K.Amber; else -> K.Violet }
    val activeScore = cards.asSequence().flatMap { it.slots.asSequence() }.firstOrNull { it.server.id == activeId }
    val activeCountry = activeScore?.country ?: activeId?.let { networkCountry[it] }
    val activeLabel = activeScore?.let { s ->
        val c = countryInfo(s.country)
        "${c?.flag ?: "🌐"} ${c?.name ?: s.country} · سرور ${cards.firstOrNull { it.country.code == s.country }?.slots?.indexOfFirst { it.server.id == activeId }.takeIf { it != null && it >= 0 }?.plus(1) ?: 1}"
    } ?: activeCountry?.let { code -> countryInfo(code)?.let { "${it.flag} ${it.name}" } } ?: "تونل امن KARA"

    AuroraBackground(accent) {
        LazyColumn(
            modifier = Modifier.fillMaxSize().systemBarsPadding().padding(horizontal = 18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            contentPadding = PaddingValues(top = 10.dp, bottom = 24.dp)
        ) {
            item(key = "header") {
                Row(Modifier.fillMaxWidth().padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    KalanLogo(Modifier.size(38.dp))
                    Spacer(Modifier.width(9.dp))
                    Column(Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("KARA", style = TextStyle(brush = K.Brand, fontSize = 25.sp, fontWeight = FontWeight.Black, letterSpacing = 3.sp))
                            Text(" VPN", color = K.TextHi, fontSize = 22.sp, fontWeight = FontWeight.Light, letterSpacing = 2.sp)
                        }
                        Text("تونل امن و هوشمند برای اپراتور شما", color = K.TextLo, fontSize = 9.sp, letterSpacing = 0.3.sp)
                    }
                    Column(horizontalAlignment = Alignment.End) {
                        StatusPill(status, accent)
                        Box {
                            TextButton(onClick = { menu = true }, colors = ButtonDefaults.textButtonColors(contentColor = K.Cyan),
                                contentPadding = PaddingValues(horizontal = 8.dp)) { Text("منو ⋮", fontSize = 12.sp) }
                            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                                DropdownMenuItem(text = { Text("تازه‌سازی جایگاه‌ها و اسکن دوباره", color = K.TextHi) }, onClick = {
                                    menu = false; vm.refreshSlots()
                                })
                                DropdownMenuItem(text = { Text("افزودن سرور", color = K.TextHi) }, onClick = { menu = false; showAdd = true })
                                DropdownMenuItem(text = { Text("عیب‌یابی اتصال", color = K.TextHi) }, onClick = {
                                    menu = false; diagLeak = false; showDiag = true; vm.runDiagnostics(false)
                                })
                                DropdownMenuItem(text = { Text("تست نشت (IP / DNS / IPv6)", color = K.TextHi) }, onClick = {
                                    menu = false; diagLeak = true; showDiag = true; vm.runDiagnostics(true)
                                })
                                DropdownMenuItem(text = { Text("تقسیم ترافیک برنامه‌ها", color = K.TextHi) }, onClick = { menu = false; showSplit = true })
                                DropdownMenuItem(text = { Text("حالت انتقال: " + when (transportMode) {
                                    "fast" -> "سریع‌ترین"
                                    "stealth" -> "ضدسانسور (SS/CDN/UDP)"
                                    else -> "خودکار اپراتور"
                                }, color = K.TextHi) }, onClick = {
                                    menu = false; vm.cycleTransportMode()
                                })
                                DropdownMenuItem(text = { Text("اشتراک‌های لینک (Subscription)", color = K.TextHi) }, onClick = { menu = false; showSubs = true })
                                DropdownMenuItem(text = { Text("تنظیمات VPN سیستم (Kill Switch / Always-on)", color = K.TextHi) }, onClick = {
                                    menu = false
                                    try { ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) } catch (_: Exception) {}
                                })
                                DropdownMenuItem(text = { Text(if (localFirstOn) "غیرفعال‌سازی فهرست تأییدشدهٔ امضاشده" else "فعال‌سازی فهرست تأییدشدهٔ امضاشده", color = K.TextHi) }, onClick = {
                                    menu = false; vm.setUntested(!localFirstOn)
                                })
                                DropdownMenuItem(text = { Text("اسکن IP تمیز کلادفلر (CDN)", color = K.TextHi) }, onClick = { menu = false; vm.scanCleanIps() })
                                DropdownMenuItem(text = { Text("اشتراک فایل سرورهای تأییدشده", color = K.TextHi) }, onClick = {
                                    menu = false
                                    val f = vm.exportPool()
                                    if (f == null) vm.fail("هنوز فهرست تأییدشده‌ای برای اشتراک وجود ندارد") else {
                                        try {
                                            val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", f)
                                            ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("application/octet-stream")
                                                .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), "اشتراک سرورهای تأییدشده"))
                                        } catch (_: Exception) { vm.fail("اشتراک فایل ممکن نشد") }
                                    }
                                })
                                DropdownMenuItem(text = { Text("وارد کردن سرورهای تأییدشده از فایل", color = K.TextHi) }, onClick = { menu = false; importLauncher.launch(arrayOf("*/*")) })
                                DropdownMenuItem(text = { Text("آمار مصرف", color = K.TextHi) }, onClick = { menu = false; showStats = true })
                                DropdownMenuItem(text = { Text("درباره KARA VPN و مجوزها", color = K.TextHi) }, onClick = { menu = false; showAbout = true })
                            }
                        }
                    }
                }
            }

            item(key = "announce") {
                announce?.let { ann ->
                    val cur = remember { try { PackageInfoCompat.getLongVersionCode(ctx.packageManager.getPackageInfo(ctx.packageName, 0)).toInt() } catch (_: Exception) { 0 } }
                    ann.messages.take(2).forEach { Banner(it) }
                    if (cur > 0 && ann.min > cur) {
                        Banner("نسخه فعلی برنامه پشتیبانی نمی‌شود؛ برای ادامه دریافت نسخه جدید ضروری است" + if (ann.notes.isNotBlank()) ": " + ann.notes else "",
                            if (ann.url.startsWith("https://")) "دریافت" else null) { openUrl(ctx, ann.url) }
                    } else if (ann.latest > cur) {
                        Banner("نسخه جدید موجود است" + if (ann.notes.isNotBlank()) ": " + ann.notes else "",
                            if (ann.url.startsWith("https://")) "دریافت" else null) { openUrl(ctx, ann.url) }
                    }
                }
            }

            item(key = "notif_perm") {
                // Without POST_NOTIFICATIONS the persistent "connected" notification — the only
                // visible proof the tunnel is alive and the disconnect affordance — never shows.
                // Ask once (onCreate) and, if still denied, explain instead of re-prompting.
                if (android.os.Build.VERSION.SDK_INT >= 33 &&
                    ctx.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
                    android.content.pm.PackageManager.PERMISSION_GRANTED
                ) {
                    Banner("برای نمایش وضعیت اتصال و دکمه قطع در نوار اعلان‌ها، مجوز اعلان‌ها لازم است", "تنظیمات") {
                        try {
                            ctx.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                .putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName))
                        } catch (_: Throwable) {}
                    }
                }
            }

            item(key = "hero") {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    ConnectButton(status, accent) { if (status != Status.Disconnected || autoRotating) vm.disconnect() else requestConnect() }
                    AnimatedVisibility(status == Status.Connected) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("%02d:%02d:%02d".format(elapsed / 3600, elapsed % 3600 / 60, elapsed % 60),
                                color = K.TextHi, fontSize = 28.sp, fontWeight = FontWeight.Light, letterSpacing = 2.sp)
                            Row(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
                                Text("↓ ${fmtRate(downBps)}", color = K.Mint, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                Text("↑ ${fmtRate(upBps)}", color = K.Cyan, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        when (status) {
                            Status.Connected -> activeLabel
                            Status.Connecting -> "در حال برقراری تونل امن…"
                            else -> if (sel == AUTO_ID) "اتصال خودکار هوشمند · بالاترین کیفیت اپراتور" else activeLabel
                        },
                        color = if (status == Status.Connected) K.Mint else K.TextLo,
                        fontSize = 12.sp, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center
                    )
                    if (autoRotating) {
                        Spacer(Modifier.height(4.dp))
                        Text("سرور جایگزین در حال انتخاب است؛ برای توقف «قطع و توقف» را بزنید",
                            color = K.Amber, fontSize = 10.sp, textAlign = TextAlign.Center)
                    }
                    event?.let {
                        Spacer(Modifier.height(3.dp))
                        Text(it, color = K.Amber, fontSize = 10.sp, textAlign = TextAlign.Center)
                    }
                }
            }

            item(key = "operator-strip") {
                Glass(Modifier.fillMaxWidth()) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 10.dp)) {
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                Modifier.size(32.dp).background(K.Cyan.copy(alpha = 0.12f), RoundedCornerShape(11.dp)),
                                contentAlignment = Alignment.Center
                            ) { Text("📶", fontSize = 16.sp) }
                            Spacer(Modifier.width(9.dp))
                            Column(Modifier.weight(1f)) {
                                Text("اپراتور فعلی: ${opInfo.labelFa}", color = K.TextHi, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                Text(
                                    when {
                                        scanning -> progress.message.ifBlank { "اسکن هم‌زمان کاندیدها برای ${opInfo.shortFa}…" }
                                        progress.message.isNotBlank() -> progress.message
                                        else -> "پول چندکشوری امضاشده · ۲ مسیر آماده برای هر کشور · ارزیابی نسبت به سرعت و کیفیت همین اپراتور"
                                    },
                                    color = if (scanning) K.Cyan else K.TextLo, fontSize = 9.5.sp, maxLines = 2
                                )
                                val reportLine = poolReport.summaryFa()
                                if (reportLine.isNotBlank()) {
                                    Text(
                                        reportLine,
                                        color = K.TextLo, fontSize = 8.5.sp, maxLines = 2
                                    )
                                }
                            }
                            TextButton(
                                onClick = { vm.refreshSlots() }, enabled = !scanning && status == Status.Disconnected,
                                colors = ButtonDefaults.textButtonColors(contentColor = K.Cyan),
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                            ) { Text(if (scanning) "اسکن…" else "تازه‌سازی", fontSize = 11.sp, fontWeight = FontWeight.Bold) }
                        }
                        if (scanning) {
                            Spacer(Modifier.height(7.dp))
                            ScanRibbon(progress = 0.72f, color = K.Cyan, modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            }

            item(key = "tabs") {
                Row(
                    Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    tabCountries.forEach { c ->
                        val count = cards.firstOrNull { it.country.code == c.code }?.slots?.size ?: 0
                        CountryTab(c, count, tab == c.code, onClick = {
                            vm.setCountry(c.code); vm.select(AUTO_ID)
                        }, modifier = Modifier.width(84.dp))
                    }
                }
            }

            item(key = "tab-caption") {
                Row(Modifier.fillMaxWidth().padding(top = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                    val cc = countryInfo(tab) ?: COUNTRIES[0]
                    Text("${cc.flag} خروج واقعی از ${cc.name}", color = K.TextHi, fontSize = 13.sp, fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f))
                    Text("۲ مسیر هوشمند", color = K.TextLo, fontSize = 10.sp)
                }
            }

            val countrySlots = cards.firstOrNull { it.country.code == tab }?.slots.orEmpty()
            val cc = countryInfo(tab) ?: COUNTRIES[0]
            val shownSlots = countrySlots.take(OperatorSlotEngine.SLOTS_PER_COUNTRY)
            itemsIndexed(shownSlots, key = { _, item -> "slot-${item.server.id}" }) { idx, score ->
                SlotCard(
                    score = score,
                    country = cc,
                    rank = idx + 1,
                    selected = sel == score.server.id,
                    active = status == Status.Connected && activeId == score.server.id,
                    livePingMs = liveDelays[score.server.id],
                    onClick = {
                        if (status == Status.Disconnected) vm.select(score.server.id)
                    }
                )
            }
            val emptyCount = (OperatorSlotEngine.SLOTS_PER_COUNTRY - shownSlots.size).coerceAtLeast(0)
            if (emptyCount > 0) {
                items(emptyCount) { i ->
                    EmptySlotCard(cc, shownSlots.size + i, opInfo.shortFa, scanning)
                }
            }

            if (status == Status.Connected) {
                item(key = "speed-test") {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                        TextButton(onClick = { vm.speedTest() },
                            enabled = !speedBusy,
                            colors = ButtonDefaults.textButtonColors(contentColor = K.Cyan)) {
                            Text("تست سرعت واقعی تونل اپراتور", fontSize = 11.sp)
                        }
                    }
                }
            }
        }
        if (!splashDone) {
            SplashOverlay()
        }
    }

    if (showAdd || pendingLink != null) AddDialog(tab, pendingLink.orEmpty(),
        { showAdd = false; vm.pendingLink.value = null }) { c, l -> vm.addServer(c, l); showAdd = false; vm.pendingLink.value = null }
    if (showDiag) DiagDialog(diagTitle, diag, diagBusy, { vm.runDiagnostics(diagLeak) }) { showDiag = false }
    if (showSplit) SplitDialog { showSplit = false }
    if (showSubs) SubsDialog(subs, subsBusy, { vm.addSub(it) }, { vm.removeSub(it) }, { vm.refreshSubscriptions() }) { showSubs = false }
    if (showStats) StatsDialog(upTotal, downTotal, status == Status.Connected) { showStats = false }
    if (showAbout) AboutDialog { showAbout = false }
    error?.let {
        AlertDialog(
            onDismissRequest = vm::dismissError, containerColor = K.Bg1, shape = RoundedCornerShape(24.dp),
            textContentColor = K.TextHi,
            confirmButton = {
                Row {
                    if (status != Status.Disconnected || autoRotating) {
                        TextButton(onClick = { vm.dismissError(); vm.disconnect() }) { Text("قطع و توقف", color = K.Red) }
                    }
                    TextButton(onClick = vm::dismissError) { Text("باشه", color = K.Cyan) }
                }
            },
            text = { Text(it) }
        )
    }
}

@Composable
fun AddDialog(defaultCountry: String, initialLink: String, onDismiss: () -> Unit, onAdd: (String, String) -> Unit) {
    var c by remember { mutableStateOf(defaultCountry) }
    var link by remember(initialLink) { mutableStateOf(initialLink) }
    val clip = androidx.compose.ui.platform.LocalClipboardManager.current
    AlertDialog(
        onDismissRequest = onDismiss, containerColor = K.Bg1, shape = RoundedCornerShape(24.dp),
        title = { Text("افزودن سرور به KARA VPN", color = K.TextHi) },
        text = {
            Column {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    COUNTRIES.forEach { k -> FilterChip(selected = c == k.code, onClick = { c = k.code }, label = { Text(k.flag) }) }
                }
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(link, { link = it }, label = { Text("لینک vless / vmess / trojan / ss / hy2 / tuic یا WireGuard") },
                    modifier = Modifier.fillMaxWidth().height(170.dp))
                TextButton(onClick = { clip.getText()?.text?.let { link = it } }) { Text("چسباندن از کلیپ‌بورد", color = K.Cyan, fontSize = 12.sp) }
                Text("پس از افزودن، سرور فقط بعد از آزمایش واقعی و تعیین کشور خروجی وارد جایگاه‌ها می‌شود.",
                    color = K.TextLo, fontSize = 10.sp)
                if (initialLink.isNotBlank()) {
                    // The link was handed to us by another app (browser, messenger, QR scanner):
                    // a config can carry a foreign server, a sniffable transport or a bogus SNI.
                    Text("⚠ لینک از خارج برنامه دریافت شده است. قبل از ذخیره، آدرس و پورت را بررسی کنید؛ " +
                        "سرور افزوده‌شده ترافیک شما را می‌بیند.",
                        color = K.Amber, fontSize = 10.sp)
                }
            }
        },
        confirmButton = { TextButton(onClick = { onAdd(c, link) }) { Text("ذخیره", color = K.Cyan) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("لغو", color = K.TextLo) } }
    )
}
