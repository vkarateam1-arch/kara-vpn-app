package app.kalan

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.LaunchedEffect
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin
import kotlin.random.Random
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** KALAN animated obsidian background with slow gold/emerald aurora and orbital rings. */
@Composable
fun AuroraBackground(accent: Color, content: @Composable BoxScope.() -> Unit) {
    val inf = rememberInfiniteTransition(label = "kalan_aurora")
    val t by inf.animateFloat(
        0f, 1f, infiniteRepeatable(tween(16000, easing = LinearEasing), RepeatMode.Reverse), label = "aurora_t"
    )
    val spin by inf.animateFloat(0f, 360f, infiniteRepeatable(tween(52000, easing = LinearEasing)), label = "orbit")
    val stars = remember {
        val rnd = Random(42)
        List(110) { Triple(rnd.nextFloat(), rnd.nextFloat(), rnd.nextFloat()) }
    }
    Box(
        Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(K.Bg0, K.Bg1, Color(0xFF070B12))))
            .drawBehind {
                val c1 = Offset(size.width * (0.14f + 0.28f * t), size.height * 0.10f)
                val c2 = Offset(size.width * (0.92f - 0.30f * t), size.height * 0.50f)
                // Milky-way band: diagonal crimson/ember nebula glow.
                rotate(-24f, center) {
                    drawOval(
                        brush = Brush.radialGradient(
                            colors = listOf(K.Violet.copy(alpha = 0.20f), K.Cyan.copy(alpha = 0.10f), Color.Transparent),
                            center = center, radius = size.width * 0.75f
                        ),
                        topLeft = Offset(center.x - size.width * 0.75f, center.y - size.height * 0.22f),
                        size = Size(size.width * 1.5f, size.height * 0.44f)
                    )
                }
                // Starfield with gentle twinkle.
                for ((i, s) in stars.withIndex()) {
                    val tw = 0.35f + 0.65f * abs(sin(t * 6.283f + i * 1.7f))
                    drawCircle(
                        Color.White.copy(alpha = tw * (0.35f + s.second * 0.65f)),
                        radius = (0.8f + s.third * 1.6f).dp.toPx(),
                        center = Offset(s.first * size.width, s.second * size.height)
                    )
                }
                drawCircle(Brush.radialGradient(
                    colors = listOf(accent.copy(alpha = 0.22f), Color.Transparent), center = c1, radius = size.width * 0.72f
                ), radius = size.width * 0.72f, center = c1)
                drawCircle(Brush.radialGradient(
                    colors = listOf(K.Violet.copy(alpha = 0.10f), Color.Transparent), center = c2, radius = size.width * 0.60f
                ), radius = size.width * 0.60f, center = c2)
                // Subtle orbital arcs behind the cards for depth.
                val center = Offset(size.width / 2f, size.height * 0.25f)
                val r = size.width * 0.62f
                drawArc(K.Cyan.copy(alpha = 0.06f), spin, 140f, false,
                    topLeft = Offset(center.x - r, center.y - r), size = Size(r * 2, r * 2),
                    style = Stroke(width = 1.5.dp.toPx()))
                drawArc(K.Cyan.copy(alpha = 0.05f), -spin * 0.7f, 110f, false,
                    topLeft = Offset(center.x - r * 0.78f, center.y - r * 0.78f), size = Size(r * 1.56f, r * 1.56f),
                    style = Stroke(width = 1.dp.toPx()))
            },
        content = content
    )
}

@Composable
fun Glass(
    modifier: Modifier = Modifier, selected: Boolean = false, glow: Color = K.Violet,
    onClick: (() -> Unit)? = null, content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(22.dp)
    val border = if (selected) Brush.linearGradient(listOf(glow, K.Cyan, K.Violet))
    else Brush.linearGradient(listOf(K.Stroke, Color(0xFF182231)))
    val m = modifier.clip(shape)
        .background(if (selected) glow.copy(alpha = 0.14f) else K.Glass.copy(alpha = 0.92f))
        .border(1.dp, border, shape)
    Column(if (onClick != null) m.clickable(onClick = onClick) else m, content = content)
}

/** Luxury shield + K monogram. */
@Composable
fun KalanLogo(modifier: Modifier = Modifier, size: Dp = 40.dp) {
    Canvas(modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        fun shield(inset: Float): Path = Path().apply {
            val l = inset
            val r = w - inset
            val top = inset
            val bottom = h - inset
            moveTo(w * 0.5f, top)
            lineTo(r * 0.92f, top + (bottom - top) * 0.14f)
            lineTo(r * 0.86f, top + (bottom - top) * 0.56f)
            quadraticBezierTo(r * 0.78f, top + (bottom - top) * 0.86f, w * 0.5f, bottom)
            quadraticBezierTo(l * 0.22f + w * 0.0f, top + (bottom - top) * 0.86f, l + (r - l) * 0.14f, top + (bottom - top) * 0.56f)
            lineTo(l + (r - l) * 0.08f, top + (bottom - top) * 0.14f)
            close()
        }
        drawPath(shield(w * 0.04f), Brush.linearGradient(listOf(K.Violet, K.Cyan, K.Red)))
        drawPath(shield(w * 0.10f), Color(0xFF080C13))
        drawPath(shield(w * 0.14f), Brush.linearGradient(listOf(K.Violet.copy(alpha = 0.55f), K.Cyan.copy(alpha = 0.25f))), style = Stroke(width = w * 0.018f))
        val sw = w * 0.085f
        val gold = K.Cyan
        drawLine(gold, Offset(w * 0.38f, h * 0.31f), Offset(w * 0.38f, h * 0.69f), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(gold, Offset(w * 0.63f, h * 0.31f), Offset(w * 0.40f, h * 0.50f), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(K.Red, Offset(w * 0.41f, h * 0.50f), Offset(w * 0.65f, h * 0.69f), strokeWidth = sw, cap = StrokeCap.Round)
    }
}

@Composable
fun PowerIcon(color: Color, size: Dp) {
    Canvas(Modifier.size(size)) {
        val d = this.size.minDimension
        val sw = d * 0.11f
        val side = d * 0.78f
        drawArc(color, -55f, 290f, false, Offset((d - side) / 2, d - side - sw / 2), Size(side, side),
            style = Stroke(width = sw, cap = StrokeCap.Round))
        drawLine(color, Offset(d / 2, sw / 2), Offset(d / 2, d * 0.5f), strokeWidth = sw, cap = StrokeCap.Round)
    }
}

/** Rotating wireframe globe: meridians narrow/widen with rotation (alive, professional). */
@Composable
fun GlobeBadge(color: Color, connecting: Boolean, modifier: Modifier = Modifier) {
    val inf = rememberInfiniteTransition(label = "globe")
    val rot by inf.animateFloat(
        0f, 360f,
        infiniteRepeatable(tween(if (connecting) 3000 else 9000, easing = LinearEasing)),
        label = "globe_rot"
    )
    Canvas(modifier) {
        val d = size.minDimension
        val c = center
        val r = d / 2f
        drawCircle(
            Brush.radialGradient(listOf(color.copy(alpha = 0.35f), Color.Transparent), center = c, radius = r),
            radius = r, center = c
        )
        drawCircle(color.copy(alpha = 0.9f), radius = r * 0.92f, center = c, style = Stroke(width = d * 0.035f))
        for (i in 0..2) {
            val ang = rot + i * 60f
            val wScale = abs(cos(Math.toRadians(ang.toDouble()))).toFloat().coerceAtLeast(0.08f)
            drawOval(
                color = color.copy(alpha = 0.75f),
                topLeft = Offset(c.x - r * 0.92f * wScale, c.y - r * 0.92f),
                size = Size(r * 1.84f * wScale, r * 1.84f),
                style = Stroke(width = d * 0.02f)
            )
        }
        drawLine(color.copy(alpha = 0.65f), Offset(c.x - r * 0.92f, c.y), Offset(c.x + r * 0.92f, c.y), strokeWidth = d * 0.02f)
        for (off in listOf(-0.5f, 0.5f)) {
            val wHalf = r * 0.92f * kotlin.math.sqrt(1f - off * off)
            drawLine(
                color.copy(alpha = 0.4f),
                Offset(c.x - wHalf, c.y + r * 0.92f * off),
                Offset(c.x + wHalf, c.y + r * 0.92f * off),
                strokeWidth = d * 0.015f
            )
        }
        drawCircle(color, radius = d * 0.045f, center = c)
    }
}

@Composable
fun ConnectButton(status: Status, accent: Color, onClick: () -> Unit) {
    val inf = rememberInfiniteTransition(label = "connect_btn")
    val breathe by inf.animateFloat(0.92f, 1.08f, infiniteRepeatable(tween(1900, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "b")
    val spin by inf.animateFloat(0f, 360f, infiniteRepeatable(tween(900, easing = LinearEasing)), label = "s")
    val orbit by inf.animateFloat(0f, 360f, infiniteRepeatable(tween(9000, easing = LinearEasing)), label = "o")
    val orbit2 by inf.animateFloat(360f, 0f, infiniteRepeatable(tween(7000, easing = LinearEasing)), label = "o2")
    val c by animateColorAsState(accent, tween(500), label = "c")
    Box(Modifier.size(212.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val r = size.minDimension / 2
            val k = if (status == Status.Disconnected) 0.95f else breathe
            drawCircle(Brush.radialGradient(colors = listOf(c.copy(alpha = 0.40f), Color.Transparent), center = center, radius = r),
                radius = r * k)
            drawCircle(c.copy(alpha = 0.20f), radius = r * 0.78f, style = Stroke(1.dp.toPx()))
            drawArc(K.Cyan.copy(alpha = 0.22f), orbit, 80f, false,
                topLeft = Offset(center.x - r * 0.88f, center.y - r * 0.88f),
                size = Size(r * 1.76f, r * 1.76f), style = Stroke(2.dp.toPx(), cap = StrokeCap.Round))
            drawArc(K.Violet.copy(alpha = 0.18f), orbit2, 55f, false,
                topLeft = Offset(center.x - r * 0.80f, center.y - r * 0.80f),
                size = Size(r * 1.6f, r * 1.6f), style = Stroke(1.5.dp.toPx(), cap = StrokeCap.Round))
            val ringR = r * 0.63f
            val tl = Offset(center.x - ringR, center.y - ringR)
            val sz = Size(ringR * 2, ringR * 2)
            val w = 6.dp.toPx()
            if (status == Status.Connecting) {
                rotate(spin, center) {
                    drawArc(Brush.sweepGradient(listOf(Color.Transparent, c, K.Cyan), center), 0f, 300f, false, tl, sz,
                        style = Stroke(w, cap = StrokeCap.Round))
                }
            } else {
                drawArc(Brush.sweepGradient(listOf(c, K.Cyan, K.Red, c), center), 0f, 360f, false, tl, sz,
                    style = Stroke(w, cap = StrokeCap.Round))
            }
            drawCircle(Brush.radialGradient(colors = listOf(Color(0xFF1B2433), Color(0xFF070B12)), center = center, radius = ringR),
                radius = ringR - w / 2)
        }
        Box(
            Modifier.size(132.dp).clip(CircleShape)
                .background(Brush.radialGradient(listOf(Color(0xFF172131), Color(0xFF080C13))))
                .border(1.dp, Brush.linearGradient(listOf(c.copy(alpha = 0.8f), K.Violet.copy(alpha = 0.45f))), CircleShape)
                .clickable(onClick = onClick),
            contentAlignment = Alignment.Center
        ) { GlobeBadge(c, connecting = status == Status.Connecting, modifier = Modifier.size(92.dp)) }
    }
}

/** Entry splash: KARA VPN letters fade/glow in left-to-right while the
 *  first slots load behind it (bounded, never blocks beyond its timeout). */
@Composable
fun SplashOverlay() {
    val letters = "KARA VPN"
    var started by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { started = true }
    Box(
        Modifier.fillMaxSize().background(K.Bg0),
        contentAlignment = Alignment.Center
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            KalanLogo(Modifier.size(72.dp))
            Spacer(Modifier.height(18.dp))
            Row {
                letters.forEachIndexed { i, ch ->
                    val a by animateFloatAsState(
                        if (started) 1f else 0f,
                        animationSpec = tween(650, delayMillis = i * 140),
                        label = "splash_letter_$i"
                    )
                    if (ch == ' ') {
                        Spacer(Modifier.width(10.dp))
                    } else {
                        Text(
                            ch.toString(),
                            style = androidx.compose.ui.text.TextStyle(
                                brush = K.Brand, fontSize = 34.sp,
                                fontWeight = FontWeight.Black, letterSpacing = 2.sp
                            ),
                            modifier = Modifier.alpha(a).offset(y = (14 * (1f - a)).dp)
                        )
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            val sub by animateFloatAsState(
                if (started) 1f else 0f,
                animationSpec = tween(700, delayMillis = 1100),
                label = "splash_sub"
            )
            Text("تونل امن و سریع", color = K.TextLo, fontSize = 13.sp, modifier = Modifier.alpha(sub))
        }
    }
}

@Composable
fun StatusPill(status: Status, accent: Color) {
    val label = when (status) { Status.Connected -> "محافظت فعال"; Status.Connecting -> "در حال اتصال"; else -> "غیرفعال" }
    val pulsing by rememberInfiniteTransition(label = "pill").animateFloat(
        0.45f, 1f, infiniteRepeatable(tween(1200), RepeatMode.Reverse), label = "pulse"
    )
    val shape = RoundedCornerShape(50)
    Row(
        Modifier.clip(shape).background(accent.copy(alpha = 0.13f)).border(1.dp, accent.copy(alpha = 0.38f), shape)
            .padding(horizontal = 11.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(8.dp).clip(CircleShape).background(accent.copy(alpha = if (status == Status.Disconnected) 0.7f else pulsing)))
        Spacer(Modifier.width(7.dp))
        Text(label, color = accent, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
fun Tag(text: String, color: Color = K.Cyan) {
    Text(text, color = color, fontSize = 10.sp, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.clip(RoundedCornerShape(8.dp)).background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.22f), RoundedCornerShape(8.dp))
            .padding(horizontal = 7.dp, vertical = 2.dp))
}

/** Animated country tab showing real slot count (0..SLOTS_PER_COUNTRY). */
@Composable
fun CountryTab(country: Country, count: Int, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val bg by animateColorAsState(
        if (selected) K.Cyan.copy(alpha = 0.13f) else K.Glass.copy(alpha = 0.82f), tween(350), label = "tab_bg"
    )
    val border by animateColorAsState(
        if (selected) K.Cyan.copy(alpha = 0.75f) else K.Stroke.copy(alpha = 0.7f), tween(350), label = "tab_border"
    )
    val glow by animateColorAsState(
        if (selected) K.Mint.copy(alpha = 0.9f) else K.TextLo.copy(alpha = 0.45f), tween(350), label = "tab_count"
    )
    val shape = RoundedCornerShape(20.dp)
    Column(
        modifier.clip(shape).background(bg).border(BorderStroke(1.dp, border), shape).clickable(onClick = onClick)
            .padding(vertical = 10.dp, horizontal = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(country.flag, fontSize = 23.sp)
        Spacer(Modifier.height(3.dp))
        Text(country.name, color = if (selected) K.TextHi else K.TextLo, fontSize = 10.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium, maxLines = 1)
        Spacer(Modifier.height(3.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(5.dp).clip(CircleShape).background(if (count > 0) K.Mint else glow))
            Spacer(Modifier.width(4.dp))
            Text("$count/${OperatorSlotEngine.SLOTS_PER_COUNTRY}", color = if (count > 0) K.Mint else K.TextLo.copy(alpha = 0.7f), fontSize = 9.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
fun MetricRing(value: Int, label: String, color: Color, modifier: Modifier = Modifier) {
    val v = value.coerceIn(1, 100)
    val anim by animateFloatAsState(v / 100f, tween(950, easing = FastOutSlowInEasing), label = "ring_$label")
    Box(modifier, contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val stroke = 5.dp.toPx()
            val inset = stroke / 2f
            val arcSize = Size(size.width - stroke, size.height - stroke)
            drawArc(K.Stroke.copy(alpha = 0.55f), -90f, 360f, false, Offset(inset, inset), arcSize,
                style = Stroke(stroke, cap = StrokeCap.Round))
            drawArc(Brush.sweepGradient(colors = listOf(color, K.Cyan, K.Red, color), center = center),
                -90f, 360f * anim, false, Offset(inset, inset), arcSize,
                style = Stroke(stroke, cap = StrokeCap.Round))
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text("$v٪", color = K.TextHi, fontSize = 16.sp, fontWeight = FontWeight.Black)
            Text(label, color = K.TextLo, fontSize = 8.sp)
        }
    }
}

@Composable
fun MetricBar(label: String, value: Int, color: Color, modifier: Modifier = Modifier) {
    val v = value.coerceIn(1, 100)
    val anim by animateFloatAsState(v / 100f, tween(900, easing = FastOutSlowInEasing), label = "bar_$label")
    Column(modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(label, color = K.TextLo, fontSize = 10.sp, modifier = Modifier.weight(1f))
            Text("$v٪", color = color, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(4.dp))
        Box(Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50)).background(K.Stroke.copy(alpha = 0.5f))) {
            Box(Modifier.fillMaxWidth(anim.coerceIn(0.03f, 1f)).fillMaxHeight()
                .background(Brush.horizontalGradient(listOf(color.copy(alpha = 0.55f), color)), RoundedCornerShape(50)))
        }
    }
}

/** Gliding scan progress ribbon (no raw metrics). */
@Composable
fun ScanRibbon(progress: Float, modifier: Modifier = Modifier, color: Color = K.Cyan) {
    val inf = rememberInfiniteTransition(label = "scan_ribbon")
    val glide by inf.animateFloat(-0.1f, 1.1f, infiniteRepeatable(tween(1600, easing = LinearEasing)), label = "g")
    Canvas(modifier.height(4.dp).fillMaxWidth()) {
        val radius = CornerRadius(size.height / 2f, size.height / 2f)
        drawRoundRect(color = K.Stroke.copy(alpha = 0.5f), cornerRadius = radius)
        val w = (size.width * progress.coerceIn(0.06f, 1f)).coerceAtLeast(size.height)
        drawRoundRect(
            brush = Brush.horizontalGradient(listOf(color.copy(alpha = 0.35f), color, K.Violet)),
            size = Size(w.coerceAtMost(size.width), size.height), cornerRadius = radius
        )
        val gx = size.width * glide
        if (gx in 0f..size.width) {
            drawCircle(Color.White.copy(alpha = 0.55f), radius = size.height / 2f, center = Offset(gx, size.height / 2f))
        }
    }
}

@Composable
fun SlotCard(
    score: OperatorSlotScore, country: Country, rank: Int,
    selected: Boolean, active: Boolean, livePingMs: Int? = null, onClick: () -> Unit
) {
    val shape = RoundedCornerShape(24.dp)
    val glow by animateColorAsState(if (selected) K.Mint else K.Violet, tween(450), label = "slot_glow")
    val border = if (selected) Brush.linearGradient(listOf(K.Violet, K.Cyan, K.Red))
    else Brush.linearGradient(listOf(K.Stroke, Color(0xFF1C2A3C), K.Violet.copy(alpha = 0.35f)))
    val pulsing = if (selected || active) {
        // Only the card the user is actually looking at animates: a 24-slot list would
        // otherwise keep ~48 infinite transitions alive (one per visible card) and
        // invalidate every frame for rings nobody is watching.
        rememberInfiniteTransition(label = "slot_pulse").animateFloat(
            0.55f, 1f, infiniteRepeatable(tween(1100), RepeatMode.Reverse), label = "p"
        ).value
    } else 1f
    Column(
        Modifier.fillMaxWidth().clip(shape)
            .background(Brush.linearGradient(
                if (selected) listOf(Color(0xFF1E0508), Color(0xFF140609), Color(0xFF0B0B0D))
                else listOf(K.Glass.copy(alpha = 0.96f), Color(0xFF0B0B0F))
            ))
            .border(if (selected) 1.5.dp else 1.dp, border, shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(54.dp), contentAlignment = Alignment.Center) {
                val flagSpin = if (selected || active) {
                    rememberInfiniteTransition(label = "flag_ring").animateFloat(
                        0f, 360f, infiniteRepeatable(tween(12000, easing = LinearEasing)), label = "flag_spin"
                    ).value
                } else 0f
                Canvas(Modifier.fillMaxSize()) {
                    rotate(flagSpin) {
                        drawArc(
                            Brush.sweepGradient(listOf(K.Violet, K.Cyan, K.Red, K.Violet)),
                            0f, 360f, false,
                            topLeft = Offset(1.dp.toPx(), 1.dp.toPx()),
                            size = Size(size.width - 2.dp.toPx(), size.height - 2.dp.toPx()),
                            style = Stroke(2.dp.toPx(), cap = StrokeCap.Round)
                        )
                    }
                    drawCircle(glow.copy(alpha = 0.16f), radius = size.minDimension / 2 - 4.dp.toPx(), center = center)
                }
                Box(
                    Modifier.size(40.dp).clip(CircleShape)
                        .background(Brush.radialGradient(listOf(Color(0xFF1A1A1E), Color(0xFF0B0B0D))))
                        .border(1.dp, glow.copy(alpha = 0.65f), CircleShape),
                    contentAlignment = Alignment.Center
                ) { Text(country.flag, fontSize = 24.sp) }
            }
            Spacer(Modifier.width(11.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("سرور $rank · ${country.name}", color = K.TextHi, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    if (active) {
                        Spacer(Modifier.width(6.dp))
                        Box(Modifier.size(7.dp).clip(CircleShape).background(K.Mint.copy(alpha = pulsing)))
                        Spacer(Modifier.width(4.dp))
                        Text("متصل", color = K.Mint, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
                Spacer(Modifier.height(10.dp))
                val pingText = when {
                    livePingMs != null && livePingMs > 0 -> "پینگ زنده: ${livePingMs}ms"
                    livePingMs != null -> "پینگ زنده: ناموفق"
                    score.latencyMs > 0 && score.readyPool -> "آخرین پینگ شناخته‌شده: ${score.latencyMs}ms"
                    score.latencyMs > 0 -> "پینگ روی این شبکه: ${score.latencyMs}ms"
                    else -> "پینگ روی سیم‌کارت فعلی: در حال سنجش"
                }
                Text(pingText, color = K.TextLo, fontSize = 10.sp)
            }
            Box(
                Modifier.size(22.dp).clip(CircleShape)
                    .border(1.5.dp, if (selected) K.Mint else K.Stroke, CircleShape)
                    .padding(4.dp)
                    .background(if (selected) K.Mint else Color.Transparent, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                if (selected) Text("✓", color = Color(0xFF06110D), fontSize = 9.sp, fontWeight = FontWeight.Black)
            }
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            MetricRing(score.total, "کیفیت", glow, Modifier.size(76.dp))
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    if (score.readyPool) "پشتیبان آماده" else "تأییدشده روی این سیم",
                    color = K.TextLo, fontSize = 10.sp
                )
            }
        }
    }
}

@Composable
fun EmptySlotCard(country: Country, index: Int, operatorShort: String, scanning: Boolean) {
    val inf = rememberInfiniteTransition(label = "empty_slot")
    val pulse by inf.animateFloat(0.38f, 0.92f, infiniteRepeatable(tween(1500), RepeatMode.Reverse), label = "ep")
    val spin by inf.animateFloat(0f, 360f, infiniteRepeatable(tween(3600, easing = LinearEasing)), label = "es")
    val shape = RoundedCornerShape(24.dp)
    Column(
        Modifier.fillMaxWidth().heightIn(min = 154.dp).clip(shape)
            .background(Brush.linearGradient(listOf(Color(0xFF0B121C), Color(0xFF080D15))))
            .border(1.dp, K.Stroke.copy(alpha = pulse), shape).padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Box(Modifier.size(46.dp), contentAlignment = Alignment.Center) {
            Canvas(Modifier.fillMaxSize().rotate(spin)) {
                drawArc(K.Cyan.copy(alpha = if (scanning) 0.75f else 0.22f), 0f, 250f, false,
                    topLeft = Offset(1.dp.toPx(), 1.dp.toPx()),
                    size = Size(size.width - 2.dp.toPx(), size.height - 2.dp.toPx()),
                    style = Stroke(2.5.dp.toPx(), cap = StrokeCap.Round))
            }
            Text(country.flag, fontSize = 22.sp, modifier = Modifier.alpha(if (scanning) pulse else 0.45f))
        }
        Spacer(Modifier.height(8.dp))
        Text("جایگاه ${index + 1} · ${if (scanning) "در حال آزمایش…" else "در انتظار اسکن"}", color = K.TextHi, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(4.dp))
        Text(
            if (scanning) "اسکنر $operatorShort خوراک اپراتور را می‌سنجد و اولین سرور تأییدشده همین‌جا نمایش داده می‌شود"
            else "برای پر شدن جایگاه‌ها، اسکن دوباره را بزنید",
            color = K.TextLo, fontSize = 10.sp, lineHeight = 15.sp
        )
        if (scanning) {
            Spacer(Modifier.height(10.dp))
            ScanRibbon(progress = pulse, modifier = Modifier.fillMaxWidth(0.65f))
        }
    }
}

@Composable
fun Banner(text: String, actionLabel: String? = null, onAction: () -> Unit = {}) {
    Glass(Modifier.fillMaxWidth().padding(top = 6.dp)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(text, color = K.TextHi, fontSize = 11.sp, modifier = Modifier.weight(1f))
            if (actionLabel != null) androidx.compose.material3.TextButton(onClick = onAction) { Text(actionLabel, color = K.Cyan, fontSize = 11.sp) }
        }
    }
}
