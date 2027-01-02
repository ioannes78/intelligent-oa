# PM‑01 Keycloak 恢复试验提供器

仅为一次性合成 realm `pm01-recovery-mail-synthetic` 的单节点实测候选。普通登录和普通密码更新仍使用 Keycloak 原生流程。独立的恢复执行只在原生操作令牌与当前用户匹配时加入专用密码更新动作。

提供器在提交改密时捕获目标账号的在线会话 ID，由 Keycloak 验证并更新密码。在原生动作完成前复核这些 ID 的归属并逐个删除仍在线的会话，删除失败时标记当前事务回滚。会话集合超过 64 项时拒绝本次操作。拒绝使用原生的全账号退出选项。这个切片仅覆盖在线会话，OA 旧 Cookie 是否在令牌到期前被拒仍需同候选联测。

用已核验的 Java 21 和 Keycloak 26.8.4 离线检查。在工作区外的私有输出目录生成临时 JAR，绝不将 JAR 或启动配置纳入 Git。

```sh
# 从 qa/integration/keycloak-recovery 执行，KC_LIB 指向 Keycloak 的 lib/lib/main
mkdir -p "$BUILD_DIR/classes"
"$JAVA_HOME/bin/javac" -cp "$KC_LIB/*" -d "$BUILD_DIR/classes" \
  src/main/java/internal/oa/recovery/*.java src/test/java/internal/oa/recovery/ScopeCheck.java
"$JAVA_HOME/bin/java" -cp "$BUILD_DIR/classes:$KC_LIB/*" internal.oa.recovery.ScopeCheck
"$JAVA_HOME/bin/jar" --create --file "$BUILD_DIR/pm01-synthetic-recovery.jar" \
  -C "$BUILD_DIR/classes" internal/oa/recovery/ScopedResetPassword.class \
  -C "$BUILD_DIR/classes" internal/oa/recovery/ScopedPasswordUpdate.class \
  -C src/main/resources META-INF/services
```

在已经核验出站范围的临时副本中，将 JAR 加入 `providers` 后使用 `scoped_recovery_realm` 生成的 realm 导入参数。复跑驱动 `reset_slice.py` 只在进程内消费合成链接，记录聚合状态。它与服务端限频探针、原生 OA 会话联测和 Chrome 恢复页面分别取证。
