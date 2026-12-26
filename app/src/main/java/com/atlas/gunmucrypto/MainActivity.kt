package com.atlas.gunmucrypto

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.Scaffold
import androidx.compose.ui.Modifier
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.lifecycle.lifecycleScope
import com.atlas.gunmucrypto.core.AppController
import com.atlas.gunmucrypto.core.AppTab
import com.atlas.gunmucrypto.ui.BottomNavBar
import com.atlas.gunmucrypto.ui.EncryptDialog
import com.atlas.gunmucrypto.ui.GmColors
import com.atlas.gunmucrypto.ui.GunmuTheme
import com.atlas.gunmucrypto.ui.HomeScreen
import com.atlas.gunmucrypto.ui.MethodDetailScreen
import com.atlas.gunmucrypto.ui.MethodsScreen
import com.atlas.gunmucrypto.ui.SignatureScreen

class MainActivity : ComponentActivity() {
    private lateinit var controller: AppController

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        controller = AppController(applicationContext, lifecycleScope)
        setContent {
            GunmuTheme {
                val pickApkLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.OpenDocument(),
                ) { uri -> controller.onApkPicked(uri) }
                val pickKeystoreLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.OpenDocument(),
                ) { uri -> controller.onKeystorePicked(uri) }

                val pickApkFor: (String?) -> Unit = { methodId ->
                    controller.pendingMethodId = methodId
                    pickApkLauncher.launch(arrayOf("*/*"))
                }

                val detail = controller.detailMethodId
                BackHandler(enabled = detail != null) {
                    controller.detailMethodId = null
                }

                Scaffold(
                    modifier = Modifier
                        .fillMaxSize()
                        .imePadding(),
                    containerColor = GmColors.Bg,
                    contentWindowInsets = WindowInsets(0, 0, 0, 0),
                    bottomBar = {
                        if (detail == null) {
                            BottomNavBar(
                                selected = controller.tab,
                                onSelect = { controller.tab = it },
                            )
                        }
                    },
                ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                            .statusBarsPadding(),
                    ) {
                        if (detail != null) {
                            MethodDetailScreen(
                                controller = controller,
                                methodId = detail,
                                onBack = { controller.detailMethodId = null },
                                onPickForMethod = { id -> pickApkFor(id) },
                            )
                        } else {
                            when (controller.tab) {
                                AppTab.HOME -> HomeScreen(
                                    controller = controller,
                                    onPickApk = { pickApkFor(null) },
                                    onOpenMethod = { controller.detailMethodId = it },
                                    onGoMethods = { controller.tab = AppTab.METHODS },
                                )
                                AppTab.METHODS -> MethodsScreen(
                                    controller = controller,
                                    onOpenMethod = { controller.detailMethodId = it },
                                )
                                AppTab.SIGNATURE -> SignatureScreen(
                                    controller = controller,
                                    onPickKeystore = { pickKeystoreLauncher.launch(arrayOf("*/*")) },
                                )
                            }
                        }
                    }
                }
                EncryptDialog(controller)
            }
        }
    }
}
