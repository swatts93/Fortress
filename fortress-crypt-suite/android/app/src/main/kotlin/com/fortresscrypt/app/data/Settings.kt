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

package com.fortresscrypt.app.data

import android.content.Context
import androidx.core.content.edit
import com.fortresscrypt.core.SecurityLevel

/** What happens to the real data when a duress password opens a file (see FC-02). */
enum class DuressPolicy(val label: String, val override: Boolean?) {
    LEVEL_DEFAULT("Follow security level (paranoid/fortress wipe)", null),
    ALWAYS("Always wipe real data", true),
    NEVER("Never wipe real data", false),
}

/** Non-secret preferences. Nothing sensitive is stored here. */
class Settings(context: Context, defaultLevel: SecurityLevel) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var defaultLevel: SecurityLevel =
        SecurityLevel.fromId(prefs.getString("level", null) ?: "") ?: defaultLevel
        set(v) { field = v; prefs.edit { putString("level", v.id) } }

    /** Seconds in background before the vault locks; 0 = immediately. */
    var autoLockSeconds: Int = prefs.getInt("autolock", 60)
        set(v) { field = v; prefs.edit { putInt("autolock", v) } }

    var blockScreenshots: Boolean = prefs.getBoolean("secure", true)
        set(v) { field = v; prefs.edit { putBoolean("secure", v) } }

    var duressPolicy: DuressPolicy =
        DuressPolicy.entries.firstOrNull { it.name == prefs.getString("duress", null) } ?: DuressPolicy.LEVEL_DEFAULT
        set(v) { field = v; prefs.edit { putString("duress", v.name) } }

    fun clear() = prefs.edit { clear() }
}
