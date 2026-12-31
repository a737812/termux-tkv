# 发布签名（release signing）

自 **v1.3.1** 起，termux-tkv 的每一个 release APK 都用**同一把固定签名证书**签名，可以直接覆盖升级（保留数据），不会出现「应用未安装 / 签名冲突」。

## 固定的签名证书

- 证书 SHA-256 指纹（同时写在 [`cert.sha256`](cert.sha256)，CI 每次构建都会比对，不一致直接失败）：
  `A6:AF:E8:C3:F3:5D:60:E3:CA:2C:95:19:E3:B8:B2:EE:F1:34:B0:13:8D:43:64:02:40:EF:D0:B1:F7:B2:AE:AD`
- 证书 SHA-1：`F3:B7:4D:BE:AD:37:C5:68:98:EC:63:7E:1E:79:BD:13:23:7B:B4:7B`
- 算法：RSA 4096 / SHA256withRSA，有效期 10000 天
- Subject：`CN=termux-tkv, O=io.termux, C=CN`
- 别名：`tkv`，格式 PKCS12

校验手里 APK 的签名（与上面的指纹比对）：

```bash
$ANDROID_HOME/build-tools/34.0.0/apksigner verify --print-certs termux-tkv-vX.Y.Z.apk
# 或者
keytool -printcert -jarfile termux-tkv-vX.Y.Z.apk   # 仅 v1 JAR 签名会显示，v2/v3 用 apksigner
```

## 私钥放在哪

- 仓库里**不放**私钥（`.gitignore` 忽略 `*.p12` / `*.jks` / `*.keystore`）。
- GitHub Actions Secrets 里保存了 4 个值，CI 从它们还原 keystore，**不再在 runner 上 keytool -genkeypair**：
  - `TKV_KEYSTORE_B64`：PKCS12 keystore 的 base64
  - `TKV_STORE_PASSWORD` / `TKV_KEY_PASSWORD`：keystore 与 key 的密码
  - `TKV_KEY_ALIAS`：`tkv`
- 本地另有一份备份（不在仓库内）：`termux-tkv-signing/tkv-release.p12` + `.pass`。**丢失私钥 = 以后再也无法用同一签名发版**，请妥善保管。

## 本地构建同签名 release

```bash
export KSTORES_FILE=/path/to/tkv-release.p12
export KSTORES_PASSWORD='<store password>'
export KEY_ALIAS=tkv
export KEY_PASSWORD='<key password>'
gradle assembleRelease --no-daemon
```

## 历史说明

v1.0.0 ~ v1.3.0 的 release APK 是 CI 每次 `keytool -genkeypair` 现生成的，**每个版本签名都不同**（例如 v1.2.2 证书 SHA-256 `E2:55:D8:9E:…:D8:A4`，v1.3.0 为 `21:D1:E2:88:…:05:17`），因此旧版本之间无法互相覆盖升级。从 v1.3.1 起固定签名，**从旧版切到 v1.3.1 需要卸载一次**，之后所有版本可直接覆盖升级。
