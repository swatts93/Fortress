//
//  Fortress Crypt — 6-layer cascade encryption system
//  Copyright (C) 2026 Steve Watts, The Lion's Kingdom IT Solutions, LLC
//
//  This program is free software: you can redistribute it and/or modify
//  it under the terms of the GNU Affero General Public License as published
//  by the Free Software Foundation, either version 3 of the License, or
//  (at your option) any later version.
//
//  This program is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//  GNU Affero General Public License for more details.
//
//  You should have received a copy of the GNU Affero General Public License
//  along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
//  For commercial licensing without the AGPL's copyleft obligations,
//  contact the Maintainer (see README).
//

package com.fortresscrypt.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** Palette shared with fortresscrypt.com and code.fortresscrypt.com. */
object Brand {
    val Background = Color(0xFF0A0C10)
    val Card = Color(0xFF12151C)
    val CardHigh = Color(0xFF181C25)
    val Border = Color(0xFF1E2330)
    val Text = Color(0xFFE8EAF0)
    val TextSecondary = Color(0xFF8B93A3)
    val Cyan = Color(0xFF00D4FF)
    val CyanDeep = Color(0xFF0066A0)
    val Amber = Color(0xFFF59E0B)
    val Red = Color(0xFFEF4444)
    val Emerald = Color(0xFF10B981)
}

private val scheme = darkColorScheme(
    primary = Brand.Cyan,
    onPrimary = Color(0xFF00141A),
    primaryContainer = Color(0xFF003A4D),
    onPrimaryContainer = Color(0xFFB8F1FF),
    secondary = Brand.TextSecondary,
    onSecondary = Brand.Background,
    secondaryContainer = Brand.CardHigh,
    onSecondaryContainer = Brand.Text,
    tertiary = Brand.Emerald,
    background = Brand.Background,
    onBackground = Brand.Text,
    surface = Brand.Background,
    onSurface = Brand.Text,
    surfaceVariant = Brand.Card,
    onSurfaceVariant = Brand.TextSecondary,
    surfaceContainerLowest = Brand.Background,
    surfaceContainerLow = Brand.Card,
    surfaceContainer = Brand.Card,
    surfaceContainerHigh = Brand.CardHigh,
    surfaceContainerHighest = Brand.CardHigh,
    outline = Brand.Border,
    outlineVariant = Brand.Border,
    error = Brand.Red,
    onError = Color.White,
    errorContainer = Color(0xFF3B1212),
    onErrorContainer = Color(0xFFFFDAD6),
)

@Composable
fun FortressTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = scheme, content = content)
}
