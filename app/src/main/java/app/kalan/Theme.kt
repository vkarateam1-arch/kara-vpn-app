package app.kalan

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** KARA VPN — black & crimson luxury theme. */
object K {
    val Bg0 = Color(0xFF050505)
    val Bg1 = Color(0xFF0B0B0D)
    val Bg2 = Color(0xFF141416)
    val Glass = Color(0xFF101013)
    val Stroke = Color(0xFF2A2A2E)
    // Legacy token names kept; values are the KARA black/crimson palette.
    val Violet = Color(0xFFE50914)
    val Cyan = Color(0xFFFF7A18)
    val Mint = Color(0xFF2EE59D)
    val Amber = Color(0xFFFF9F1C)
    val Red = Color(0xFFFF2E4D)
    val Aqua = Color(0xFFFF5C47)
    val TextHi = Color(0xFFFFF6F6)
    val TextLo = Color(0xFFA1A1AA)
    val Brand = Brush.linearGradient(
        listOf(Color(0xFF8F060F), Color(0xFFE50914), Color(0xFFFF7A18), Color(0xFFFFC24B))
    )
    val Shield = Brush.linearGradient(
        listOf(Color(0xFFFF5C47), Color(0xFFE50914), Color(0xFF8F060F))
    )
}

private val KaraTypography = Typography(
    titleLarge = TextStyle(fontSize = 24.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.4.sp),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 21.sp),
    labelSmall = TextStyle(fontSize = 11.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.25.sp)
)

@Composable
fun KaraTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = K.Cyan,
            onPrimary = Color(0xFF1A0505),
            primaryContainer = Color(0xFF2A0A0E),
            onPrimaryContainer = K.TextHi,
            secondary = K.Violet,
            onSecondary = Color(0xFF1A0505),
            tertiary = K.Mint,
            background = K.Bg0,
            onBackground = K.TextHi,
            surface = K.Glass,
            onSurface = K.TextHi,
            surfaceVariant = K.Bg1,
            onSurfaceVariant = K.TextLo,
            outline = K.Stroke,
            error = K.Red
        ),
        typography = KaraTypography,
        content = content
    )
}
