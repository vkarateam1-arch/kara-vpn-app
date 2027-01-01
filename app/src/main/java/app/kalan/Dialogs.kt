package app.kalan

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
private fun KDialog(title: String, onDismiss: () -> Unit, confirm: @Composable () -> Unit, content: @Composable () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss, containerColor = K.Bg1, shape = RoundedCornerShape(24.dp), textContentColor = K.TextHi,
        title = { Text(title, color = K.TextHi) }, text = content, confirmButton = confirm,
        dismissButton = { TextButton(onClick = onDismiss) { Text("بستن", color = K.TextLo) } }
    )
}

@Composable
fun DiagDialog(title: String, checks: List<Check>?, busy: Boolean, onRun: () -> Unit, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val clipboard = LocalClipboardManager.current
    KDialog(title, onDismiss, confirm = { TextButton(onClick = onRun, enabled = !busy) { Text(if (busy) "در حال بررسی…" else "اجرای دوباره", color = K.Cyan) } }) {
        Column {
            if (checks.isNullOrEmpty()) Text(if (busy) "لطفاً صبر کنید…" else "هنوز اجرا نشده است.", color = K.TextLo, fontSize = 13.sp)
            LazyColumn(Modifier.heightIn(max = 380.dp)) {
                items(checks.orEmpty()) { c ->
                    Column(Modifier.padding(vertical = 6.dp)) {
                        Text((if (c.ok) "✓ " else "✗ ") + c.name, color = if (c.ok) K.Mint else K.Red, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                        Text(c.detail, color = K.TextLo, fontSize = 12.sp)
                    }
                }
            }
            TextButton(onClick = { try { ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) } catch (_: Exception) {} }) {
                Text("تنظیمات VPN سیستم (Always-on و قطع‌کن‌اضطراری)", color = K.Amber, fontSize = 12.sp)
            }
            TextButton(onClick = {
                val summary = buildString {
                    appendLine("KARA VPN diagnostics — $title")
                    checks.orEmpty().forEach { c ->
                        appendLine((if (c.ok) "✓ " else "✗ ") + c.name + ": " + c.detail)
                    }
                }
                clipboard.setText(AnnotatedString(summary))
            }, enabled = !checks.isNullOrEmpty()) {
                Text("کپی خلاصه عیب‌یابی برای پشتیبانی", color = K.Cyan, fontSize = 12.sp)
            }
        }
    }
}

@Composable
fun SplitDialog(onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val saved = remember { SplitTunnel.load(ctx) }
    var mode by remember { mutableStateOf(saved.mode) }
    var selected by remember { mutableStateOf(saved.packages) }
    var apps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            val pm = ctx.packageManager
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            pm.queryIntentActivities(intent, 0).map { it.activityInfo.packageName to it.loadLabel(pm).toString() }
                .filter { it.first != ctx.packageName }.distinctBy { it.first }.sortedBy { it.second.lowercase() }
        }
    }
    KDialog("تقسیم ترافیک برنامه‌ها", onDismiss, confirm = {
        TextButton(onClick = { SplitTunnel.save(ctx, mode, selected); onDismiss() }) { Text("ذخیره", color = K.Cyan) }
    }) {
        Column {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("off" to "خاموش", "exclude" to "این‌ها بدون VPN", "include" to "فقط این‌ها با VPN").forEach { (m, l) ->
                    FilterChip(selected = mode == m, onClick = { mode = m }, label = { Text(l, fontSize = 11.sp) })
                }
            }
            Text("تغییرات از اتصال بعدی اعمال می‌شود.", color = K.TextLo, fontSize = 11.sp, modifier = Modifier.padding(vertical = 4.dp))
            LazyColumn(Modifier.heightIn(max = 360.dp)) {
                items(apps) { (pkg, label) ->
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = pkg in selected, enabled = mode != "off",
                            onCheckedChange = { on -> selected = if (on) selected + pkg else selected - pkg })
                        Text(label, color = K.TextHi, fontSize = 14.sp, maxLines = 1)
                    }
                }
            }
        }
    }
}

@Composable
fun StatsDialog(upNow: Long, downNow: Long, connected: Boolean, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val sessions = remember { Stats.load(ctx) }
    val fmt = remember { SimpleDateFormat("MM/dd HH:mm", Locale.getDefault()) }
    val weekAgo = System.currentTimeMillis() - 7L * 86400_000
    val week = sessions.filter { it.start >= weekAgo }
    KDialog("آمار مصرف", onDismiss, confirm = {}) {
        Column {
            if (connected) Text("جلسه فعلی: ↓ ${Stats.fmtBytes(downNow)}   ↑ ${Stats.fmtBytes(upNow)}", color = K.Mint, fontSize = 13.sp)
            Text("۷ روز گذشته: ↓ ${Stats.fmtBytes(week.sumOf { it.down })}   ↑ ${Stats.fmtBytes(week.sumOf { it.up })}   (${week.size} اتصال)",
                color = K.TextHi, fontSize = 13.sp, modifier = Modifier.padding(vertical = 6.dp))
            Text("این آمار فقط روی همین گوشی ذخیره می‌شود.", color = K.TextLo, fontSize = 11.sp)
            LazyColumn(Modifier.heightIn(max = 300.dp).padding(top = 6.dp)) {
                items(sessions.take(30)) { s ->
                    Text("${fmt.format(Date(s.start))} · ${s.durationMs / 60000} دقیقه · ↓ ${Stats.fmtBytes(s.down)} ↑ ${Stats.fmtBytes(s.up)}",
                        color = K.TextLo, fontSize = 12.sp, modifier = Modifier.padding(vertical = 2.dp))
                }
            }
        }
    }
}

@Composable
fun SubsDialog(
    subs: List<Subscriptions.Sub>, busy: Boolean,
    onAdd: (String) -> Unit, onRemove: (String) -> Unit, onRefresh: () -> Unit, onDismiss: () -> Unit
) {
    var url by remember { mutableStateOf("") }
    val fmt = remember { SimpleDateFormat("MM/dd HH:mm", Locale.getDefault()) }
    KDialog("اشتراک‌های لینک (Subscription)", onDismiss, confirm = {
        TextButton(onClick = onRefresh, enabled = !busy && subs.isNotEmpty()) {
            Text(if (busy) "در حال دریافت…" else "به‌روزرسانی", color = K.Cyan)
        }
    }) {
        Column {
            Text("لینک اشتراک https (ساده یا Base64) را وارد کنید؛ لینک‌ها روی همین گوشی از شبکهٔ فیزیکی دریافت و در فهرست سرورها ادغام می‌شوند.",
                color = K.TextLo, fontSize = 11.sp)
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(url, { url = it }, label = { Text("https://…") }, singleLine = true,
                modifier = Modifier.fillMaxWidth())
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { if (url.isNotBlank()) { onAdd(url.trim()); url = "" } }, enabled = !busy) {
                    Text("افزودن", color = K.Cyan)
                }
                if (subs.isNotEmpty()) Text("${subs.sumOf { it.links.size }} لینک از ${subs.size} اشتراک",
                    color = K.TextLo, fontSize = 11.sp)
            }
            LazyColumn(Modifier.heightIn(max = 300.dp)) {
                items(subs) { s ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(s.url, color = K.TextHi, fontSize = 12.sp, maxLines = 2)
                            Text("${s.links.size} لینک" + (if (s.updatedAt > 0) " · " + fmt.format(Date(s.updatedAt)) else " · هنوز دریافت نشده"),
                                color = K.TextLo, fontSize = 10.sp)
                        }
                        TextButton(onClick = { onRemove(s.url) }) { Text("حذف", color = K.Red, fontSize = 11.sp) }
                    }
                }
            }
        }
    }
}

@Composable
fun AboutDialog(onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val version = remember {
        try {
            val pi = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
            val code = if (android.os.Build.VERSION.SDK_INT >= 28) pi.longVersionCode else pi.versionCode.toLong()
            "${pi.versionName ?: "?"} (کد $code)"
        } catch (_: Exception) { "نامشخص" }
    }
    val text = remember { try { ctx.assets.open("NOTICE.txt").bufferedReader().readText() } catch (_: Exception) { "" } }
    KDialog("درباره KARA VPN و مجوزها", onDismiss, confirm = {}) {
        LazyColumn(Modifier.heightIn(max = 420.dp)) {
            item { Text("نسخهٔ نصب‌شده: $version", color = K.Mint, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(bottom = 8.dp)) }
            if (SUPPORT_EMAIL.isNotBlank()) {
                item { Text("پشتیبانی: $SUPPORT_EMAIL", color = K.TextLo, fontSize = 12.sp, modifier = Modifier.padding(bottom = 8.dp)) }
            }
            item { Text(text, color = K.TextLo, fontSize = 12.sp) }
        }
    }
}

fun openUrl(ctx: Context, url: String) {
    if (!url.startsWith("https://")) return
    try { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } catch (_: Exception) {}
}
