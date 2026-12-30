use serde_json::{json, Value};
#[cfg(unix)]
use std::time::Instant;
use std::{
    cmp::Ordering,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug)]
pub struct BackendSelection {
    pub backend_root: PathBuf,
    pub bundled_backend: PathBuf,
    pub runtime_dir: PathBuf,
    pub active_version: String,
    pub bundled_version: String,
    pub native_fingerprint: Option<String>,
    pub using_core_slot: bool,
    pub pending_verification: bool,
}

fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
}

pub fn detect_install_mode(current_exe: &Path, development: bool) -> &'static str {
    if development {
        return "dev";
    }
    #[cfg(windows)]
    {
        if let Some(dir) = current_exe.parent() {
            if dir.join("uninstall.exe").is_file() {
                return "windows-nsis";
            }
        }
        "windows-portable"
    }
    #[cfg(target_os = "macos")]
    {
        let text = current_exe.to_string_lossy();
        if text.contains(".app/Contents/MacOS/") {
            "macos-app"
        } else {
            "macos-portable"
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = current_exe;
        "unknown"
    }
}

fn parse_semver_core(raw: &str) -> Option<(u64, u64, u64, String)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let without_build = trimmed.split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, p.to_string()),
        None => (without_build, String::new()),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

pub fn compare_semver(left: &str, right: &str) -> Option<Ordering> {
    let (l1, l2, l3, lpre) = parse_semver_core(left)?;
    let (r1, r2, r3, rpre) = parse_semver_core(right)?;
    let ord = (l1, l2, l3).cmp(&(r1, r2, r3));
    if ord != Ordering::Equal {
        return Some(ord);
    }
    match (lpre.is_empty(), rpre.is_empty()) {
        (true, true) => Some(Ordering::Equal),
        (true, false) => Some(Ordering::Greater),
        (false, true) => Some(Ordering::Less),
        (false, false) => Some(lpre.cmp(&rpre)),
    }
}

fn read_json_file(path: &Path) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_json_atomic(path: &Path, value: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let content = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

fn active_slot_file(user_data: &Path) -> PathBuf {
    user_data.join("updates").join("core").join("active.json")
}

fn last_result_file(user_data: &Path) -> PathBuf {
    user_data.join("updates").join("last-result.json")
}

fn write_last_result(user_data: &Path, payload: Value) {
    let _ = write_json_atomic(&last_result_file(user_data), &payload);
}

fn is_valid_core_slot(dir: &Path) -> bool {
    dir.join("desktop").join("backend.mjs").is_file()
        && dir.join("out").join("index.html").is_file()
        && dir.join("package.json").is_file()
}

fn read_runtime_manifest(backend_dir: &Path) -> (String, Option<String>) {
    let runtime = read_json_file(&backend_dir.join("runtime-manifest.json"));
    let pkg = read_json_file(&backend_dir.join("package.json"));
    let version = runtime
        .as_ref()
        .and_then(|v| v["version"].as_str())
        .or_else(|| pkg.as_ref().and_then(|v| v["version"].as_str()))
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string();
    let fingerprint = runtime
        .as_ref()
        .and_then(|v| v["nativeFingerprint"].as_str())
        .filter(|fp| fp.len() == 32 && fp.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_string);
    (version, fingerprint)
}

fn path_is_inside(candidate: &Path, parent: &Path) -> bool {
    let Ok(cand) = dunce::canonicalize(candidate) else {
        return false;
    };
    let Ok(root) = dunce::canonicalize(parent) else {
        return false;
    };
    cand.starts_with(&root)
}

pub fn resolve_backend_root(user_data: &Path, bundled_backend: &Path) -> BackendSelection {
    let (bundled_version, bundled_fp) = read_runtime_manifest(bundled_backend);
    let runtime_dir = bundled_backend.join("runtime");
    let default_selection = BackendSelection {
        backend_root: bundled_backend.to_path_buf(),
        bundled_backend: bundled_backend.to_path_buf(),
        runtime_dir: runtime_dir.clone(),
        active_version: bundled_version.clone(),
        bundled_version: bundled_version.clone(),
        native_fingerprint: bundled_fp.clone(),
        using_core_slot: false,
        pending_verification: false,
    };

    let active_path = active_slot_file(user_data);
    let Some(mut active) = read_json_file(&active_path) else {
        return default_selection;
    };

    let active_version = active["version"].as_str().unwrap_or("").to_string();
    let active_fp = active["nativeFingerprint"].as_str();
    let slot_dir = active["slotDir"].as_str().map(PathBuf::from);
    let releases_root = user_data.join("updates").join("core").join("releases");

    let version_newer = compare_semver(&active_version, &bundled_version) == Some(Ordering::Greater);
    let fp_matches = match (&bundled_fp, active_fp) {
        (Some(b), Some(a)) => b == a,
        _ => false,
    };
    let slot_valid = slot_dir
        .as_ref()
        .is_some_and(|dir| path_is_inside(dir, &releases_root) && is_valid_core_slot(dir));

    if !version_newer || !fp_matches || !slot_valid {
        // Stale or incompatible L1 slot (e.g., user installed a newer full package). Clear it.
        let _ = fs::remove_file(&active_path);
        return default_selection;
    }

    let pending = active["pendingVerification"].as_bool().unwrap_or(false);
    let attempts = active["attemptCount"].as_u64().unwrap_or(0);

    if pending && attempts >= 2 {
        let fallback = rollback_active_record(
            user_data,
            bundled_backend,
            &active,
            &bundled_version,
            bundled_fp.as_deref(),
            "新版本连续两次启动未就绪，已自动回滚至上一稳定版本。",
        );
        return fallback.unwrap_or(default_selection);
    }

    if pending {
        active["attemptCount"] = json!(attempts + 1);
        let _ = write_json_atomic(&active_path, &active);
    }

    let chosen_dir = slot_dir.unwrap();
    BackendSelection {
        backend_root: chosen_dir.clone(),
        bundled_backend: bundled_backend.to_path_buf(),
        runtime_dir,
        active_version,
        bundled_version,
        native_fingerprint: bundled_fp,
        using_core_slot: true,
        pending_verification: pending,
    }
}

fn rollback_active_record(
    user_data: &Path,
    bundled_backend: &Path,
    failed_record: &Value,
    bundled_version: &str,
    bundled_fp: Option<&str>,
    reason: &str,
) -> Option<BackendSelection> {
    let active_path = active_slot_file(user_data);
    let releases_root = user_data.join("updates").join("core").join("releases");
    let failed_version = failed_record["version"].as_str().unwrap_or("unknown");

    let prev_dir = failed_record["previousSlotDir"].as_str().map(PathBuf::from);
    let prev_version = failed_record["previousVersion"].as_str();

    if let (Some(prev_slot), Some(prev_ver)) = (prev_dir, prev_version) {
        let newer = compare_semver(prev_ver, bundled_version) == Some(Ordering::Greater);
        if newer && path_is_inside(&prev_slot, &releases_root) && is_valid_core_slot(&prev_slot) {
            let restored_record = json!({
                "version": prev_ver,
                "nativeFingerprint": bundled_fp,
                "slotDir": prev_slot.to_string_lossy(),
                "pendingVerification": false,
                "attemptCount": 0,
                "updatedAt": now_iso(),
            });
            let _ = write_json_atomic(&active_path, &restored_record);
            write_last_result(
                user_data,
                json!({
                    "status": "rolled_back",
                    "mode": "core",
                    "failedVersion": failed_version,
                    "restoredVersion": prev_ver,
                    "reason": reason,
                    "at": now_iso(),
                }),
            );
            return Some(BackendSelection {
                backend_root: prev_slot.clone(),
                bundled_backend: bundled_backend.to_path_buf(),
                runtime_dir: bundled_backend.join("runtime"),
                active_version: prev_ver.to_string(),
                bundled_version: bundled_version.to_string(),
                native_fingerprint: bundled_fp.map(str::to_string),
                using_core_slot: true,
                pending_verification: false,
            });
        }
    }

    let _ = fs::remove_file(&active_path);
    write_last_result(
        user_data,
        json!({
            "status": "rolled_back",
            "mode": "core",
            "failedVersion": failed_version,
            "restoredVersion": bundled_version,
            "reason": reason,
            "at": now_iso(),
        }),
    );
    None
}

pub fn mark_slot_healthy(user_data: &Path, selection: &BackendSelection) {
    if !selection.using_core_slot || !selection.pending_verification {
        return;
    }
    let active_path = active_slot_file(user_data);
    let Some(mut active) = read_json_file(&active_path) else {
        return;
    };
    let from_version = active["fromVersion"]
        .as_str()
        .or_else(|| active["previousVersion"].as_str())
        .unwrap_or(&selection.bundled_version)
        .to_string();
    let resume_protection = active["resumeProtection"].as_bool().unwrap_or(false);
    active["pendingVerification"] = json!(false);
    active["attemptCount"] = json!(0);
    active["verifiedAt"] = json!(now_iso());
    let _ = write_json_atomic(&active_path, &active);

    write_last_result(
        user_data,
        json!({
            "status": "updated",
            "mode": "core",
            "fromVersion": from_version,
            "version": selection.active_version,
            "resumeProtection": resume_protection,
            "at": now_iso(),
        }),
    );

    // Prune older core slots except active and previousSlotDir.
    let releases_root = user_data.join("updates").join("core").join("releases");
    let keep_active = active["slotDir"].as_str().map(PathBuf::from);
    let keep_prev = active["previousSlotDir"].as_str().map(PathBuf::from);
    if let Ok(entries) = fs::read_dir(&releases_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if keep_active.as_ref().is_some_and(|p| p == &path)
                || keep_prev.as_ref().is_some_and(|p| p == &path)
            {
                continue;
            }
            let _ = fs::remove_dir_all(&path);
        }
    }
}

pub fn rollback_pending_slot_and_relaunch(
    user_data: &Path,
    selection: &BackendSelection,
    reason: &str,
) -> bool {
    if !selection.using_core_slot || !selection.pending_verification {
        return false;
    }
    let active_path = active_slot_file(user_data);
    let Some(active) = read_json_file(&active_path) else {
        return false;
    };
    let _ = rollback_active_record(
        user_data,
        &selection.bundled_backend,
        &active,
        &selection.bundled_version,
        selection.native_fingerprint.as_deref(),
        reason,
    );
    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = Command::new(exe);
        cmd.arg("--wait-pid").arg(std::process::id().to_string());
        detach_command(&mut cmd);
        let _ = cmd.spawn();
    }
    true
}

pub fn schedule_apply_update(
    user_data: &Path,
    current_exe: &Path,
    selection: &BackendSelection,
    plan: &Value,
) -> Result<(), String> {
    let mode = plan["mode"].as_str().ok_or("缺少更新模式。")?;
    let version = plan["version"].as_str().ok_or("缺少目标版本号。")?;
    let from_version = plan["fromVersion"]
        .as_str()
        .unwrap_or(&selection.active_version);
    let resume_protection = plan["resumeProtection"].as_bool().unwrap_or(false);

    if mode == "core" {
        let slot_dir = PathBuf::from(plan["slotDir"].as_str().ok_or("缺少核心更新槽位路径。")?);
        let releases_root = user_data.join("updates").join("core").join("releases");
        if !path_is_inside(&slot_dir, &releases_root) || !is_valid_core_slot(&slot_dir) {
            return Err("核心更新槽位无效或不完整。".into());
        }
        let fingerprint = plan["nativeFingerprint"]
            .as_str()
            .ok_or("缺少核心更新指纹。")?;
        if selection.native_fingerprint.as_deref() != Some(fingerprint) {
            return Err("核心更新指纹与当前宿主不匹配。".into());
        }

        let active_path = active_slot_file(user_data);
        let prev = read_json_file(&active_path);
        let prev_slot_dir = prev
            .as_ref()
            .and_then(|v| v["slotDir"].as_str())
            .filter(|p| Path::new(p) != slot_dir.as_path())
            .map(str::to_string);
        let prev_version = prev
            .as_ref()
            .and_then(|v| v["version"].as_str())
            .map(str::to_string);

        let record = json!({
            "version": version,
            "fromVersion": from_version,
            "nativeFingerprint": fingerprint,
            "slotDir": slot_dir.to_string_lossy(),
            "previousSlotDir": prev_slot_dir,
            "previousVersion": prev_version,
            "pendingVerification": true,
            "attemptCount": 0,
            "resumeProtection": resume_protection,
            "updatedAt": now_iso(),
        });
        write_json_atomic(&active_path, &record)?;

        let mut cmd = Command::new(current_exe);
        cmd.arg("--wait-pid").arg(std::process::id().to_string());
        detach_command(&mut cmd);
        cmd.spawn()
            .map_err(|e| format!("无法启动新版本进程：{e}"))?;
        return Ok(());
    }

    // L2 full-package handoff: copy our own native binary into temp dir so we never lock the install dir.
    let pid = std::process::id();
    let temp_dir = std::env::temp_dir().join(format!("envguardcc-updater-{pid}"));
    fs::create_dir_all(&temp_dir).map_err(|e| format!("无法创建临时更新目录：{e}"))?;

    let helper_name = if cfg!(windows) {
        format!("EnvGuardCC-Updater-{pid}.exe")
    } else {
        format!("EnvGuardCC-Updater-{pid}")
    };
    let helper_exe = temp_dir.join(helper_name);
    fs::copy(current_exe, &helper_exe).map_err(|e| format!("无法准备更新接力程序：{e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&helper_exe, fs::Permissions::from_mode(0o755));
    }

    let target_dir = current_exe
        .parent()
        .ok_or("无法确定当前安装目录。")?
        .to_path_buf();
    let target_app = locate_macos_app_bundle(current_exe);

    let handoff = json!({
        "mode": mode,
        "version": version,
        "fromVersion": from_version,
        "resumeProtection": resume_protection,
        "waitPid": pid,
        "userData": user_data.to_string_lossy(),
        "targetExe": current_exe.to_string_lossy(),
        "targetDir": target_dir.to_string_lossy(),
        "targetApp": target_app.as_ref().map(|p| p.to_string_lossy().to_string()),
        "installerPath": plan["installerPath"].as_str(),
        "sourceDir": plan["sourceDir"].as_str(),
        "sourceAppPath": plan["sourceAppPath"].as_str(),
    });
    let plan_file = temp_dir.join("plan.json");
    write_json_atomic(&plan_file, &handoff)?;

    let mut cmd = Command::new(&helper_exe);
    cmd.arg("--apply-update").arg(&plan_file);
    detach_command(&mut cmd);
    cmd.spawn()
        .map_err(|e| format!("无法启动外部更新接力进程：{e}"))?;
    Ok(())
}

fn locate_macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let mut current = exe.parent();
    while let Some(dir) = current {
        if dir.extension().and_then(|e| e.to_str()) == Some("app") {
            return Some(dir.to_path_buf());
        }
        current = dir.parent();
    }
    None
}

fn detach_command(cmd: &mut Command) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | DETACHED_PROCESS
        cmd.creation_flags(0x08000000 | 0x00000008);
    }
}

pub fn handle_startup_args() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    for idx in 1..args.len() {
        if args[idx] == "--wait-pid" {
            if let Some(pid_str) = args.get(idx + 1) {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    wait_for_pid_exit(pid, Duration::from_secs(30));
                    thread::sleep(Duration::from_millis(250));
                }
            }
            return None;
        }
        if args[idx] == "--apply-update" {
            let Some(plan_path) = args.get(idx + 1) else {
                return Some(2);
            };
            let code = run_apply_update(Path::new(plan_path));
            return Some(code);
        }
    }
    None
}

fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    if pid == 0 || pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                return true;
            }
            let wait_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            let result = WaitForSingleObject(handle, wait_ms);
            CloseHandle(handle);
            result == WAIT_OBJECT_0
        }
    }
    #[cfg(unix)]
    {
        let start = Instant::now();
        while start.elapsed() < timeout {
            let alive = Command::new("/bin/kill")
                .args(["-0", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !alive {
                return true;
            }
            thread::sleep(Duration::from_millis(120));
        }
        false
    }
}

fn run_apply_update(plan_path: &Path) -> i32 {
    let Some(plan) = read_json_file(plan_path) else {
        return 2;
    };
    let wait_pid = plan["waitPid"].as_u64().unwrap_or(0) as u32;
    let user_data = PathBuf::from(plan["userData"].as_str().unwrap_or(""));
    let mode = plan["mode"].as_str().unwrap_or("");
    let version = plan["version"].as_str().unwrap_or("unknown");
    let from_version = plan["fromVersion"].as_str().unwrap_or("unknown");
    let resume_protection = plan["resumeProtection"].as_bool().unwrap_or(false);
    let target_exe = PathBuf::from(plan["targetExe"].as_str().unwrap_or(""));

    if wait_pid > 0 {
        let exited = wait_for_pid_exit(wait_pid, Duration::from_secs(45));
        if !exited {
            write_last_result(
                &user_data,
                json!({
                    "status": "failed",
                    "mode": mode,
                    "fromVersion": from_version,
                    "version": version,
                    "error": "等待旧版本进程退出超时，已取消更新。",
                    "at": now_iso(),
                }),
            );
            relaunch_target(&target_exe, plan["targetApp"].as_str().map(PathBuf::from));
            return 1;
        }
        // Extra grace delay so Windows releases file locks and single-instance mutex.
        thread::sleep(Duration::from_millis(400));
    }

    let result = match mode {
        "nsis" => apply_nsis_update(&plan),
        "portable" => apply_portable_update(&plan),
        "macos-app" => apply_macos_app_update(&plan),
        _ => Err(format!("不支持的更新模式：{mode}")),
    };

    match result {
        Ok(()) => {
            // Clear any older L1 core slot so the newly installed full package takes precedence.
            let _ = fs::remove_file(active_slot_file(&user_data));
            write_last_result(
                &user_data,
                json!({
                    "status": "updated",
                    "mode": mode,
                    "fromVersion": from_version,
                    "version": version,
                    "resumeProtection": resume_protection,
                    "at": now_iso(),
                }),
            );
            relaunch_target(&target_exe, plan["targetApp"].as_str().map(PathBuf::from));
            0
        }
        Err(error) => {
            write_last_result(
                &user_data,
                json!({
                    "status": "failed",
                    "mode": mode,
                    "fromVersion": from_version,
                    "version": version,
                    "error": error,
                    "at": now_iso(),
                }),
            );
            relaunch_target(&target_exe, plan["targetApp"].as_str().map(PathBuf::from));
            1
        }
    }
}

fn relaunch_target(target_exe: &Path, target_app: Option<PathBuf>) {
    #[cfg(target_os = "macos")]
    {
        if let Some(app) = target_app {
            if app.exists() {
                let mut cmd = Command::new("/usr/bin/open");
                cmd.arg("-n").arg(&app);
                detach_command(&mut cmd);
                let _ = cmd.spawn();
                return;
            }
        }
    }
    let _ = target_app;
    if target_exe.exists() {
        let mut cmd = Command::new(target_exe);
        detach_command(&mut cmd);
        let _ = cmd.spawn();
    }
}

fn apply_nsis_update(plan: &Value) -> Result<(), String> {
    let installer = PathBuf::from(plan["installerPath"].as_str().ok_or("缺少安装包路径。")?);
    let target_dir = plan["targetDir"].as_str().ok_or("缺少安装目录。")?;
    if !installer.is_file() {
        return Err("安装包文件不存在。".into());
    }
    let mut cmd = Command::new(&installer);
    // NSIS requires /D= to be the very last argument without quotes.
    cmd.arg("/S").arg(format!("/D={target_dir}"));
    let status = cmd
        .status()
        .map_err(|e| format!("无法启动安装程序：{e}"))?;
    if !status.success() {
        return Err(format!(
            "静默安装未成功（退出码 {:?}）。",
            status.code()
        ));
    }
    Ok(())
}

fn move_path_with_retry(src: &Path, dst: &Path) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..20 {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err) => {
                // Cross-device rename fallback.
                if copy_recursive(src, dst).is_ok() {
                    let remove_res = if src.is_dir() {
                        fs::remove_dir_all(src)
                    } else {
                        fs::remove_file(src)
                    };
                    if remove_res.is_ok() {
                        return Ok(());
                    }
                }
                last_err = err.to_string();
                if attempt < 19 {
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
    Err(format!(
        "无法移动 {} 到 {}：{}",
        src.display(),
        dst.display(),
        last_err
    ))
}

fn copy_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
        Ok(())
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::copy(src, dst).map_err(|e| e.to_string())?;
        Ok(())
    }
}

pub fn apply_portable_update_dirs(target_dir: &Path, source_dir: &Path) -> Result<(), String> {
    let src_exe = source_dir.join("EnvGuardCC.exe");
    let src_backend = source_dir.join("backend");
    if !src_exe.is_file() || !src_backend.is_dir() {
        return Err("便携更新包内容不完整（缺少主程序或 backend 目录）。".into());
    }

    let backup_dir = target_dir.join(format!(".envguardcc-update-backup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&backup_dir);
    fs::create_dir_all(&backup_dir).map_err(|e| format!("无法创建回滚备份目录：{e}"))?;

    let dst_exe = target_dir.join("EnvGuardCC.exe");
    let dst_backend = target_dir.join("backend");
    let bak_exe = backup_dir.join("EnvGuardCC.exe");
    let bak_backend = backup_dir.join("backend");

    let mut moved_exe = false;
    let mut moved_backend = false;

    let apply_result: Result<(), String> = (|| {
        if dst_exe.exists() {
            move_path_with_retry(&dst_exe, &bak_exe)?;
            moved_exe = true;
        }
        if dst_backend.exists() {
            move_path_with_retry(&dst_backend, &bak_backend)?;
            moved_backend = true;
        }
        move_path_with_retry(&src_exe, &dst_exe)?;
        move_path_with_retry(&src_backend, &dst_backend)?;
        Ok(())
    })();

    if let Err(err) = apply_result {
        // Atomic rollback to previous working copy.
        let _ = fs::remove_file(&dst_exe);
        let _ = fs::remove_dir_all(&dst_backend);
        if moved_exe {
            let _ = move_path_with_retry(&bak_exe, &dst_exe);
        }
        if moved_backend {
            let _ = move_path_with_retry(&bak_backend, &dst_backend);
        }
        let _ = fs::remove_dir_all(&backup_dir);
        return Err(format!("便携目录替换失败，已自动回滚原版本：{err}"));
    }

    let _ = fs::remove_dir_all(&backup_dir);
    Ok(())
}

fn apply_portable_update(plan: &Value) -> Result<(), String> {
    let target_dir = PathBuf::from(plan["targetDir"].as_str().ok_or("缺少目标便携目录。")?);
    let source_dir = PathBuf::from(plan["sourceDir"].as_str().ok_or("缺少解压后的更新目录。")?);
    apply_portable_update_dirs(&target_dir, &source_dir)
}

fn apply_macos_app_update(plan: &Value) -> Result<(), String> {
    let target_app = PathBuf::from(plan["targetApp"].as_str().ok_or("缺少目标 .app 路径。")?);
    let source_app = PathBuf::from(
        plan["sourceAppPath"]
            .as_str()
            .ok_or("缺少解压后的新 .app 路径。")?,
    );
    if !source_app.is_dir() {
        return Err("新的 EnvGuardCC.app 不存在。".into());
    }
    let parent = target_app.parent().ok_or("无效的应用包目录。")?;
    let backup_app = parent.join(format!(".EnvGuardCC.app.backup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&backup_app);

    let mut backed_up = false;
    let apply_result: Result<(), String> = (|| {
        if target_app.exists() {
            move_path_with_retry(&target_app, &backup_app)?;
            backed_up = true;
        }
        move_path_with_retry(&source_app, &target_app)?;
        Ok(())
    })();

    if let Err(err) = apply_result {
        let _ = fs::remove_dir_all(&target_app);
        if backed_up {
            let _ = move_path_with_retry(&backup_app, &target_app);
        }
        return Err(format!("macOS 应用替换失败，已自动回滚：{err}"));
    }
    let _ = fs::remove_dir_all(&backup_app);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workspace(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "envguardcc-updater-test-{name}-{}-{}",
            std::process::id(),
            now_iso()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_backend(dir: &Path, version: &str, fp: &str) {
        fs::create_dir_all(dir.join("desktop")).unwrap();
        fs::create_dir_all(dir.join("out")).unwrap();
        fs::write(dir.join("desktop/backend.mjs"), "// backend").unwrap();
        fs::write(dir.join("out/index.html"), "<html></html>").unwrap();
        fs::write(
            dir.join("package.json"),
            json!({ "version": version }).to_string(),
        )
        .unwrap();
        fs::write(
            dir.join("runtime-manifest.json"),
            json!({ "version": version, "nativeFingerprint": fp }).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn semver_ordering_handles_release_and_prerelease() {
        assert_eq!(compare_semver("0.3.10", "0.3.9"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.3.9", "0.3.9"), Some(Ordering::Equal));
        assert_eq!(compare_semver("0.3.8", "0.3.9"), Some(Ordering::Less));
        assert_eq!(compare_semver("1.0.0", "1.0.0-rc.1"), Some(Ordering::Greater));
    }

    #[test]
    fn core_slot_loads_when_newer_and_matching_fingerprint_then_marks_healthy() {
        let root = temp_workspace("slot-ok");
        let user_data = root.join("user");
        let bundled = root.join("bundled");
        let fp = "0123456789abcdef0123456789abcdef";
        seed_backend(&bundled, "0.3.9", fp);

        let slot = user_data.join("updates/core/releases/0.3.10");
        seed_backend(&slot, "0.3.10", fp);
        write_json_atomic(
            &active_slot_file(&user_data),
            &json!({
                "version": "0.3.10",
                "fromVersion": "0.3.9",
                "nativeFingerprint": fp,
                "slotDir": slot.to_string_lossy(),
                "pendingVerification": true,
                "attemptCount": 0,
                "resumeProtection": true,
            }),
        )
        .unwrap();

        let sel = resolve_backend_root(&user_data, &bundled);
        assert!(sel.using_core_slot);
        assert!(sel.pending_verification);
        assert_eq!(sel.active_version, "0.3.10");
        assert_eq!(sel.backend_root, slot);

        mark_slot_healthy(&user_data, &sel);
        let active = read_json_file(&active_slot_file(&user_data)).unwrap();
        assert_eq!(active["pendingVerification"], json!(false));
        let outcome = read_json_file(&last_result_file(&user_data)).unwrap();
        assert_eq!(outcome["status"], json!("updated"));
        assert_eq!(outcome["version"], json!("0.3.10"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bundled_newer_version_overrides_stale_core_slot() {
        let root = temp_workspace("slot-stale");
        let user_data = root.join("user");
        let bundled = root.join("bundled");
        let fp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        seed_backend(&bundled, "0.4.0", fp);

        let slot = user_data.join("updates/core/releases/0.3.10");
        seed_backend(&slot, "0.3.10", fp);
        write_json_atomic(
            &active_slot_file(&user_data),
            &json!({
                "version": "0.3.10",
                "nativeFingerprint": fp,
                "slotDir": slot.to_string_lossy(),
                "pendingVerification": false,
                "attemptCount": 0,
            }),
        )
        .unwrap();

        let sel = resolve_backend_root(&user_data, &bundled);
        assert!(!sel.using_core_slot);
        assert_eq!(sel.active_version, "0.4.0");
        assert!(!active_slot_file(&user_data).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pending_slot_auto_rolls_back_after_repeated_failures() {
        let root = temp_workspace("slot-rollback");
        let user_data = root.join("user");
        let bundled = root.join("bundled");
        let fp = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        seed_backend(&bundled, "0.3.9", fp);

        let prev_slot = user_data.join("updates/core/releases/0.3.10");
        let bad_slot = user_data.join("updates/core/releases/0.3.11");
        seed_backend(&prev_slot, "0.3.10", fp);
        seed_backend(&bad_slot, "0.3.11", fp);
        write_json_atomic(
            &active_slot_file(&user_data),
            &json!({
                "version": "0.3.11",
                "nativeFingerprint": fp,
                "slotDir": bad_slot.to_string_lossy(),
                "previousSlotDir": prev_slot.to_string_lossy(),
                "previousVersion": "0.3.10",
                "pendingVerification": true,
                "attemptCount": 2,
            }),
        )
        .unwrap();

        let sel = resolve_backend_root(&user_data, &bundled);
        assert_eq!(sel.active_version, "0.3.10");
        assert_eq!(sel.backend_root, prev_slot);
        assert!(!sel.pending_verification);
        let outcome = read_json_file(&last_result_file(&user_data)).unwrap();
        assert_eq!(outcome["status"], json!("rolled_back"));
        assert_eq!(outcome["failedVersion"], json!("0.3.11"));
        assert_eq!(outcome["restoredVersion"], json!("0.3.10"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn portable_update_replaces_atomically_and_rolls_back_on_error() {
        let root = temp_workspace("portable");
        let target = root.join("installed");
        let source = root.join("new_pkg");
        fs::create_dir_all(target.join("backend")).unwrap();
        fs::write(target.join("EnvGuardCC.exe"), b"old-exe").unwrap();
        fs::write(target.join("backend/marker.txt"), "old-backend").unwrap();

        fs::create_dir_all(source.join("backend")).unwrap();
        fs::write(source.join("EnvGuardCC.exe"), b"new-exe").unwrap();
        fs::write(source.join("backend/marker.txt"), "new-backend").unwrap();

        apply_portable_update_dirs(&target, &source).unwrap();
        assert_eq!(fs::read(target.join("EnvGuardCC.exe")).unwrap(), b"new-exe");
        assert_eq!(
            fs::read_to_string(target.join("backend/marker.txt")).unwrap(),
            "new-backend"
        );

        // Incomplete package must fail cleanly without touching existing files.
        let bad_source = root.join("bad_pkg");
        fs::create_dir_all(&bad_source).unwrap();
        assert!(apply_portable_update_dirs(&target, &bad_source).is_err());
        assert_eq!(fs::read(target.join("EnvGuardCC.exe")).unwrap(), b"new-exe");
        let _ = fs::remove_dir_all(&root);
    }
}
