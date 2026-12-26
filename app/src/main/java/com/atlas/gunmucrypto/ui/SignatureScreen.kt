package com.atlas.gunmucrypto.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.atlas.gunmucrypto.core.AppController
import com.atlas.gunmucrypto.core.SignerUi

@Composable
fun SignatureScreen(
    controller: AppController,
    onPickKeystore: () -> Unit,
) {
    val signer = controller.signer
    val info = controller.apkInfo
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            GmHeader(
                title = "导出签名",
                subtitle = "覆盖安装原包，必须使用原包的签名密钥",
            )
        }
        if (!controller.signerReady) {
            item {
                GmCard {
                    Text("正在加载签名密钥…", color = GmColors.Muted, fontSize = 13.sp)
                }
            }
        } else if (signer == null) {
            item {
                GmCard {
                    Text("签名初始化失败，请尝试生成新签名。", color = GmColors.Danger, fontSize = 13.sp)
                }
            }
        } else {
            item {
                SignerCard(signer = signer)
            }
            item {
                Row {
                    OutlineActionButton(
                        text = "导入 JKS / P12",
                        onClick = onPickKeystore,
                        modifier = Modifier.weight(1f),
                        emoji = "📂",
                    )
                    Spacer(Modifier.width(10.dp))
                    OutlineActionButton(
                        text = "生成新签名",
                        onClick = { controller.generateNewSigner() },
                        modifier = Modifier.weight(1f),
                        emoji = "✨",
                    )
                }
            }
            if (info != null) {
                item {
                    CompatibilityCard(controller, signer)
                }
            }
            item {
                InfoBanner(
                    "“签名一致”是指当前签名证书的 SHA-256 与原 APK 相同。" +
                            "只导入原 APK 无法拿到私钥，必须导入构建时使用的 JKS/P12 密钥库。",
                )
            }
            item {
                GmCard(background = GmColors.Card) {
                    Column {
                        Text("覆盖安装三步", color = GmColors.Text, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(8.dp))
                        StepLine("1", "导入原签名密钥库：填 storepass、alias、keypass")
                        StepLine("2", "在“分析”页选择原 APK，本页会显示“签名一致”")
                        StepLine("3", "选择加密方案并导出；在结果里点“安装”即可覆盖")
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "注意：签名不同也能导出，但需要先卸载旧版（会丢应用数据）。" +
                                    "如果旧包启用了“签名校验”，用别的证书重签后会被 loader 拒绝启动。",
                            color = GmColors.Muted,
                            fontSize = 11.sp,
                            lineHeight = 17.sp,
                        )
                    }
                }
            }
        }
    }

    val request = controller.importRequest
    if (request != null) {
        ImportKeystoreDialog(
            fileName = request.displayName,
            onDismiss = { controller.dismissImport() },
            onConfirm = { storePass, alias, keyPass, onError ->
                controller.importSigner(storePass, alias, keyPass, onError)
            },
        )
    }
}

@Composable
private fun SignerCard(signer: SignerUi) {
    GmCard(background = GmColors.Card) {
        Column {
            Row {
                Column(Modifier.weight(1f)) {
                    Text("当前导出签名", color = GmColors.Muted, fontSize = 11.sp)
                    Spacer(Modifier.height(3.dp))
                    Text(
                        signer.alias,
                        color = GmColors.Text,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(signer.sourceLabel, color = GmColors.Accent, fontSize = 11.sp)
                }
                Pill(
                    if (signer.keyBits > 0) "${signer.keyAlgorithm} ${signer.keyBits}" else signer.keyAlgorithm,
                    GmColors.Blue,
                )
            }
            Spacer(Modifier.height(12.dp))
            Text("证书主体", color = GmColors.Muted, fontSize = 11.sp)
            Text(signer.subject, color = GmColors.Text, fontSize = 12.sp)
            Spacer(Modifier.height(8.dp))
            Text("证书 SHA-256", color = GmColors.Muted, fontSize = 11.sp)
            Spacer(Modifier.height(2.dp))
            Text(
                signer.certSha256,
                color = GmColors.Text.copy(alpha = 0.9f),
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                lineHeight = 15.sp,
            )
        }
    }
}

@Composable
private fun CompatibilityCard(controller: AppController, signer: SignerUi) {
    val info = controller.apkInfo ?: return
    val original = info.originalSignerSha
    val same = original != null && original.equals(signer.certSha256, ignoreCase = true)
    val color = when {
        same -> GmColors.Accent
        original == null -> GmColors.Warn
        else -> GmColors.Warn
    }
    val title = when {
        same -> "签名一致，可覆盖安装原包"
        original == null -> "未能读取原包签名"
        else -> "签名不一致，需先卸载旧版"
    }
    val detail = when {
        same -> "当前证书 SHA-256 与原包完全相同。导出后可直接“安装”覆盖，不会丢应用数据。"
        original == null -> "建议确认原包是完整 APK；仍可导出并全新安装，但无法保证覆盖。"
        else -> "当前证书与原包不同。直接安装会提示签名冲突，需要先卸载旧版（会清数据）。"
    }
    GmCard(background = color.copy(alpha = 0.07f)) {
        Column {
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Text(if (same) "✅" else "⚠️", fontSize = 17.sp)
                Spacer(Modifier.width(8.dp))
                Text(title, color = color, fontSize = 14.sp, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(8.dp))
            Text(detail, color = GmColors.Text.copy(alpha = 0.88f), fontSize = 12.sp, lineHeight = 18.sp)
            Spacer(Modifier.height(10.dp))
            Text("原包签名", color = GmColors.Muted, fontSize = 10.sp)
            Text(
                original ?: "未知",
                color = GmColors.Muted,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
            )
            Spacer(Modifier.height(3.dp))
            Text("当前签名", color = GmColors.Muted, fontSize = 10.sp)
            Text(
                signer.certSha256,
                color = GmColors.Muted,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
}

@Composable
private fun StepLine(no: String, text: String) {
    Row(
        modifier = Modifier.padding(vertical = 5.dp),
        verticalAlignment = androidx.compose.ui.Alignment.Top,
    ) {
        Text(
            no,
            color = Color(0xFF03130B),
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier
                .background(GmColors.Accent, RoundedCornerShape(50))
                .padding(horizontal = 7.dp, vertical = 2.dp),
        )
        Spacer(Modifier.width(8.dp))
        Text(text, color = GmColors.Text.copy(alpha = 0.9f), fontSize = 12.sp, lineHeight = 18.sp)
    }
}

@Composable
private fun ImportKeystoreDialog(
    fileName: String,
    onDismiss: () -> Unit,
    onConfirm: (String, String, String, (String) -> Unit) -> Unit,
) {
    var storePass by remember { mutableStateOf("") }
    var alias by remember { mutableStateOf("") }
    var keyPass by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!working) onDismiss() },
        containerColor = GmColors.Surface,
        shape = RoundedCornerShape(22.dp),
        title = {
            Text("导入签名密钥库", color = GmColors.Text, fontWeight = FontWeight.Bold, fontSize = 17.sp)
        },
        text = {
            Column {
                Text(
                    fileName,
                    color = GmColors.Accent,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "支持 JKS / PKCS12。alias 留空自动取第一个私钥；keypass 留空时同 storepass。",
                    color = GmColors.Muted,
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                )
                Spacer(Modifier.height(10.dp))
                GmField(
                    value = storePass,
                    onValueChange = { storePass = it; error = null },
                    label = "Store 密码",
                    password = true,
                )
                Spacer(Modifier.height(8.dp))
                GmField(
                    value = alias,
                    onValueChange = { alias = it; error = null },
                    label = "Alias（可留空）",
                    password = false,
                )
                Spacer(Modifier.height(8.dp))
                GmField(
                    value = keyPass,
                    onValueChange = { keyPass = it; error = null },
                    label = "Key 密码（可留空）",
                    password = true,
                )
                if (error != null) {
                    Spacer(Modifier.height(8.dp))
                    Text(error!!, color = GmColors.Danger, fontSize = 11.sp, lineHeight = 16.sp)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    working = true
                    error = null
                    onConfirm(storePass, alias, keyPass) { msg ->
                        working = false
                        error = msg
                    }
                },
                enabled = !working && storePass.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = GmColors.Accent,
                    contentColor = Color(0xFF03130B),
                ),
            ) {
                Text(if (working) "读取中…" else "读取并设为签名", fontWeight = FontWeight.Bold, fontSize = 12.sp)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !working) {
                Text("取消", color = GmColors.Muted)
            }
        },
    )
}

@Composable
private fun GmField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    password: Boolean,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        label = { Text(label, fontSize = 12.sp) },
        visualTransformation = if (password) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
        keyboardOptions = if (password) KeyboardOptions(keyboardType = KeyboardType.Password) else KeyboardOptions.Default,
        shape = RoundedCornerShape(13.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = GmColors.Accent,
            unfocusedBorderColor = GmColors.Stroke,
            focusedTextColor = GmColors.Text,
            unfocusedTextColor = GmColors.Text,
            focusedLabelColor = GmColors.Accent,
            unfocusedLabelColor = GmColors.Muted,
            cursorColor = GmColors.Accent,
            focusedContainerColor = GmColors.Surface2,
            unfocusedContainerColor = GmColors.Surface2,
        ),
    )
}
