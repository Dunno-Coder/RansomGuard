"""
benchmark.py — 임계값 민감도 분석·오탐률(FPR)·피해 반경(Blast Radius)·Ablation Study 자동 측정 모듈

1) 임계값 스윕 벤치마크 (`python main.py benchmark`):
   - 더미 파일 1,000개(+미끼 파일) 환경에서 경보 임계값을 [40, 50, 60, 70, 80, 90]으로 변경하며
     악성 2종(고속 암호화, 미끼 회피)과 정상 3종(대량 복사, ZIP 압축, 확장자 일괄 변경)을
     --repeats 회(기본 3회) 반복 실행해 평균±표준편차를 산출한다.
2) 피처 제거 실험 (`python main.py ablation`):
   - 임계값 80 고정 상태에서 5종 모델(Full, w/o Canary, w/o Entropy, w/o Extension, w/o Burst)을
     악성 3종(고속, 미끼 회피, 96KB 파일 대상 앞 4KB 부분 암호화)과 정상 3종으로 비교한다.

안전 원칙:
  - 모든 파일 생성·초기화·복원은 test_files/ 와 backup_vault/ 내부에서만 수행한다.
  - 실행 중 cfg.BLOCKLIST_FILE 과 cfg.LOG_FILE 을 임시 디렉터리로 격리해 운영용
    blocked_processes.json 및 log.jsonl 해시 체인이 테스트 로그로 오염되지 않게 한다.
"""

import csv
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import psutil
from watchdog.observers import Observer

from .. import backup
from .. import config as cfg
from .. import logger
from .. import recover
from .. import ui
from ..detector import RansomEventHandler
from ..verify import verify
from . import setup_test_files

DEFAULT_THRESHOLDS = [40, 50, 60, 70, 80, 90]
DEFAULT_FILE_COUNT = 1000
DEFAULT_BENIGN_COUNT = 50
# watchdog OBSERVER_TIMEOUT(0.01초)보다 커야 Windows 이벤트 배치가 지연 없이 실시간 전달된다
DEFAULT_DELAY = 0.025
DEFAULT_REPEATS = 3
# 앞 4KB 부분 암호화(header_4kb)가 전체 엔트로피 변화와 명확히 구분되도록 96KB 더미 파일 사용
PARTIAL_FILE_BYTES = 96 * 1024

CSV_FIELDS = [
    "repeat",
    "threshold",
    "scenario",
    "is_attack",
    "alerted",
    "entropy_mode",
    "detect_latency_ms",
    "affected_files_count",
    "recovery_rate_pct",
]

ABLATION_CSV_FIELDS = ["model", *CSV_FIELDS]

ABLATION_MODELS = [
    ("Full Model", None),
    ("w/o Canary", "canary"),
    ("w/o Entropy", "entropy"),
    ("w/o Extension", "ext"),
    ("w/o Burst", "burst"),
]


class _NoopCulprit:
    """벤치마크에서는 직접 띄운 자식 프로세스 PID 를 제어하므로 Sysmon 조회를 생략한다."""

    last_error = None

    def start_watch(self):
        pass

    def find(self):
        return None


def _mean_std(values):
    """숫자 목록의 (평균, 표준편차)를 반환한다. 원소가 1개면 표준편차는 0.0."""
    if not values:
        return None, None
    mean = statistics.mean(values)
    std = statistics.stdev(values) if len(values) >= 2 else 0.0
    return mean, std


def _fmt_mean_std(values, unit=""):
    mean, std = _mean_std(values)
    if mean is None:
        return "-"
    return f"{mean:.1f} ± {std:.1f}{unit}"


def _reset_logger_cache():
    logger._cache_file = None
    logger._cache_size = -1
    logger._cache_hash = logger.GENESIS_HASH


def _build_scenarios(delay=DEFAULT_DELAY, benign_count=DEFAULT_BENIGN_COUNT):
    testing_dir = Path(__file__).resolve().parent
    attack_script = str(testing_dir / "attack_sim.py")
    benign_script = str(testing_dir / "benign_sim.py")
    return [
        {
            "name": "attack_fast",
            "is_attack": True,
            "cmd": [sys.executable, attack_script, "--delay", str(delay)],
        },
        {
            "name": "attack_evade_canary",
            "is_attack": True,
            "cmd": [sys.executable, attack_script, "--delay", str(delay), "--evade-canary"],
        },
        {
            "name": "bulk_copy",
            "is_attack": False,
            "cmd": [sys.executable, benign_script, "bulk_copy",
                    "--count", str(benign_count), "--delay", str(delay)],
        },
        {
            "name": "bulk_zip",
            "is_attack": False,
            "cmd": [sys.executable, benign_script, "bulk_zip",
                    "--count", str(benign_count), "--delay", str(delay)],
        },
        {
            "name": "bulk_rename",
            "is_attack": False,
            "cmd": [sys.executable, benign_script, "bulk_rename",
                    "--count", str(benign_count), "--delay", str(delay)],
        },
    ]


def _build_ablation_scenarios(delay=DEFAULT_DELAY, benign_count=DEFAULT_BENIGN_COUNT):
    testing_dir = Path(__file__).resolve().parent
    attack_script = str(testing_dir / "attack_sim.py")
    benign_script = str(testing_dir / "benign_sim.py")
    return [
        {
            "name": "attack_fast",
            "is_attack": True,
            "dataset": "standard",
            "cmd": [sys.executable, attack_script, "--delay", str(delay)],
        },
        {
            "name": "attack_evade_canary",
            "is_attack": True,
            "dataset": "standard",
            "cmd": [sys.executable, attack_script, "--delay", str(delay), "--evade-canary"],
        },
        {
            # 96KB 더미 파일 + 미끼 회피 + 앞 4KB만 덮어쓰기 → 실제 header_4kb 탐지 여부 검증
            "name": "attack_partial_4kb",
            "is_attack": True,
            "dataset": "large_96kb",
            "cmd": [sys.executable, attack_script, "--delay", str(delay), "--evade-canary", "--partial"],
        },
        {
            "name": "bulk_copy",
            "is_attack": False,
            "dataset": "standard",
            "cmd": [sys.executable, benign_script, "bulk_copy",
                    "--count", str(benign_count), "--delay", str(delay)],
        },
        {
            "name": "bulk_zip",
            "is_attack": False,
            "dataset": "standard",
            "cmd": [sys.executable, benign_script, "bulk_zip",
                    "--count", str(benign_count), "--delay", str(delay)],
        },
        {
            "name": "bulk_rename",
            "is_attack": False,
            "dataset": "standard",
            "cmd": [sys.executable, benign_script, "bulk_rename",
                    "--count", str(benign_count), "--delay", str(delay)],
        },
    ]


def _reset_watch_dir(expected_manifest=None):
    """
    test_files/ 를 backup_vault/snapshot/ 의 깨끗한 초기 상태로 완전히 되돌린다.
    매니페스트가 주어지면 변경·누락·추가된 항목만 차등 복구해 대용량(96KB×1000) 환경에서도
    비트 단위 동일성을 보장하면서 빠르게 리셋한다.
    """
    watch = cfg.WATCH_DIR.resolve()
    snap = cfg.SNAPSHOT_DIR.resolve()
    base = cfg.BASE_DIR.resolve()

    # 안전 원칙 이중 검증: test_files/ 외부는 절대 건드리지 않는다
    if watch.parent != base or watch.name != "test_files":
        raise RuntimeError(f"안전 원칙 위반: 허용되지 않은 대상 경로 ({watch})")
    if not snap.is_dir():
        raise FileNotFoundError(f"초기화 기준 스냅샷이 없습니다: {snap}")

    if expected_manifest is None or not watch.exists():
        if watch.exists():
            shutil.rmtree(watch)
        shutil.copytree(snap, watch)
        return

    expected_set = set(expected_manifest.keys())

    # 1) 백업에 없는 추가 파일/폴더 정리 (.locked, .bak, .zip, copied_batch/ 등)
    for child in list(watch.iterdir()):
        if child.is_dir():
            shutil.rmtree(child)
        else:
            rel = child.relative_to(watch).as_posix()
            if rel not in expected_set:
                child.unlink()

    # 2) 누락되거나 내용이 달라진 원본 파일만 스냅샷에서 복원
    for rel, expected_hash in expected_manifest.items():
        dst = watch / rel
        if not dst.is_file() or backup.file_sha256(dst) != expected_hash:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(snap / rel, dst)


def _terminate_tree(pid):
    """벤치마크 시뮬레이터 프로세스와 자식 프로세스를 Suspend-First 후 즉시 종료한다."""
    try:
        proc = psutil.Process(pid)
        children = proc.children(recursive=True)
        targets = [proc] + children
    except psutil.Error:
        return
    for p in targets:
        try:
            p.suspend()
        except psutil.Error:
            pass
    for p in targets:
        try:
            p.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(targets, timeout=3)


def _run_single_trial(threshold, scenario, repeat_idx=1, expected_manifest=None):
    """단일 (임계값, 시나리오, 반복 회차) 조합을 실행하고 정량 지표를 반환한다."""
    _reset_watch_dir(expected_manifest=expected_manifest)

    cfg.ALERT_THRESHOLD = threshold
    cfg.LOG_MONITOR = False

    alerted = False
    alert_time = None
    proc_holder = {"proc": None}
    alert_lock = threading.Lock()

    def on_alert(_culprit, _score):
        nonlocal alerted, alert_time
        with alert_lock:
            if alerted:
                return
            alerted = True
            alert_time = time.perf_counter()
        proc = proc_holder["proc"]
        if proc is not None and proc.poll() is None:
            _terminate_tree(proc.pid)

    handler = RansomEventHandler(on_alert=on_alert)
    handler.culprit = _NoopCulprit()

    observer = Observer(timeout=cfg.OBSERVER_TIMEOUT)
    observer.schedule(handler, str(cfg.WATCH_DIR), recursive=True)
    observer.start()
    time.sleep(0.15)  # 감시 스레드 준비 대기

    start_time = time.perf_counter()
    sub_env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    proc = subprocess.Popen(
        scenario["cmd"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=sub_env,
    )
    proc_holder["proc"] = proc

    stdout_text = ""
    stderr_text = ""
    try:
        stdout_text, stderr_text = proc.communicate(timeout=90)
    except subprocess.TimeoutExpired:
        _terminate_tree(proc.pid)
        stdout_text, stderr_text = proc.communicate(timeout=3)

    # 경보 스레드가 실행 중이면 종료될 때까지 잠깐 대기
    if handler._alert_thread is not None and handler._alert_thread.is_alive():
        handler._alert_thread.join(timeout=3)

    # 경보로 강제 종료된 경우가 아닌데 비정상 종료했다면 원인을 즉시 출력한다
    if not alerted and proc.returncode != 0:
        err_detail = (stderr_text or stdout_text or "").strip()
        ui.warn(
            f"시뮬레이터 비정상 종료 ({scenario['name']}, returncode={proc.returncode})",
            err_detail or "stderr 출력 없음",
        )

    # 경보가 아직 안 떴다면 잔여 watchdog 이벤트가 처리되도록 잠시 대기
    if not alerted:
        time.sleep(0.3)
        if handler._alert_thread is not None and handler._alert_thread.is_alive():
            handler._alert_thread.join(timeout=3)

    handler.paused = True
    observer.stop()
    observer.join(timeout=5)

    detect_latency_ms = round((alert_time - start_time) * 1000, 2) if alerted and alert_time else ""
    ent_modes = {item[2] for item in handler.entropy_jumps if len(item) >= 3}
    entropy_mode = (
        handler.last_entropy_mode
        or ("header_4kb" if "header_4kb" in ent_modes else ("full" if ent_modes else ""))
    )

    # 피해 파일 수 측정: 백업 기준선 대비 변조(changed) + 소실/확장자변경(missing)된 원본 파일 수
    before = verify()
    affected_files_count = len(before["changed"]) + len(before["missing"])

    # 복구율 측정
    if scenario["is_attack"]:
        if alerted:
            recover.restore_all(reason=f"벤치마크 자동 복원 (threshold={threshold}, {scenario['name']})")
            after = verify()
            recovery_rate_pct = round(100.0 * after["matched"] / max(after["total"], 1), 2)
        else:
            recovery_rate_pct = 0.0
    else:
        if alerted:
            recover.restore_all(reason=f"벤치마크 오탐 후 복원 (threshold={threshold}, {scenario['name']})")
            after = verify()
            recovery_rate_pct = round(100.0 * after["matched"] / max(after["total"], 1), 2)
        else:
            recovery_rate_pct = 100.0

    return {
        "repeat": repeat_idx,
        "threshold": threshold,
        "scenario": scenario["name"],
        "is_attack": scenario["is_attack"],
        "alerted": alerted,
        "entropy_mode": entropy_mode,
        "detect_latency_ms": detect_latency_ms,
        "affected_files_count": affected_files_count,
        "recovery_rate_pct": recovery_rate_pct,
    }


def save_csv(rows, csv_path, fieldnames=None):
    with Path(csv_path).open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames or CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def generate_tradeoff_chart(rows, png_path):
    """임계값별 오탐률(FPR)과 공격 시 평균±표준편차 피해 파일 수(Blast Radius) 이중 축 그래프 생성."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams["font.family"] = ["Malgun Gothic", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    thresholds = sorted({r["threshold"] for r in rows})
    fpr_values = []
    blast_means = []
    blast_stds = []

    for th in thresholds:
        th_rows = [r for r in rows if r["threshold"] == th]
        benign_rows = [r for r in th_rows if not r["is_attack"]]
        attack_rows = [r for r in th_rows if r["is_attack"]]

        fpr = (100.0 * sum(1 for r in benign_rows if r["alerted"]) / len(benign_rows)) if benign_rows else 0.0
        mean_b, std_b = _mean_std([r["affected_files_count"] for r in attack_rows])
        fpr_values.append(round(fpr, 2))
        blast_means.append(round(mean_b or 0.0, 2))
        blast_stds.append(round(std_b or 0.0, 2))

    fig, ax1 = plt.subplots(figsize=(9.5, 5.4))
    x = list(range(len(thresholds)))
    x_labels = [str(th) for th in thresholds]

    # 왼쪽 축: 오탐률 (FPR %)
    bar_color = "#E06D53"
    bars = ax1.bar(x, fpr_values, width=0.38, color=bar_color, alpha=0.8, label="오탐률 FPR (%)")
    ax1.set_xlabel("경보 임계값 (Alert Threshold)", fontsize=11)
    ax1.set_ylabel("오탐률 FPR (%)", color=bar_color, fontsize=11)
    ax1.set_xticks(x)
    ax1.set_xticklabels(x_labels)
    ax1.set_ylim(0, max(105, max(fpr_values, default=0) + 15))
    ax1.tick_params(axis="y", labelcolor=bar_color)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    for bar, val in zip(bars, fpr_values):
        ax1.annotate(
            f"{val:.1f}%",
            xy=(bar.get_x() + bar.get_width() / 2, val),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9,
            color=bar_color,
            fontweight="bold",
        )

    # 오른쪽 축: 공격 시 평균±표준편차 피해 파일 수 (Blast Radius)
    ax2 = ax1.twinx()
    line_color = "#1F6FEB"
    ax2.errorbar(
        x,
        blast_means,
        yerr=blast_stds,
        color=line_color,
        marker="o",
        linewidth=2.4,
        markersize=7,
        capsize=4,
        label="평균 피해 파일 수 (Blast Radius, mean±std)",
    )
    ax2.set_ylabel("공격 시 평균 피해 파일 수 (개)", color=line_color, fontsize=11)
    max_y2 = max((m + s for m, s in zip(blast_means, blast_stds)), default=0)
    ax2.set_ylim(0, max(10, max_y2 * 1.25))
    ax2.tick_params(axis="y", labelcolor=line_color)

    for xi, mean_val, std_val in zip(x, blast_means, blast_stds):
        ax2.annotate(
            f"{mean_val:.1f}±{std_val:.1f}",
            xy=(xi, mean_val + std_val),
            xytext=(0, 6),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            color=line_color,
            fontweight="bold",
        )

    plt.title("RansomGuard 임계값 민감도 분석: 오탐률(FPR) vs 평균 피해 반경(Blast Radius)", fontsize=12.5, pad=14)

    handles1, labels1 = ax1.get_legend_handles_labels()
    handles2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(handles1 + handles2, labels1 + labels2, loc="upper center", frameon=True, ncol=2)

    fig.tight_layout()
    fig.savefig(png_path, dpi=150)
    plt.close(fig)


def main(thresholds=None, file_count=DEFAULT_FILE_COUNT, delay=DEFAULT_DELAY,
         benign_count=DEFAULT_BENIGN_COUNT, repeats=DEFAULT_REPEATS,
         csv_path=None, png_path=None):
    thresholds = list(DEFAULT_THRESHOLDS if thresholds is None else thresholds)
    repeats = max(1, int(repeats))
    csv_out = Path(csv_path) if csv_path else (cfg.BASE_DIR / "benchmark_results.csv")
    png_out = Path(png_path) if png_path else (cfg.BASE_DIR / "benchmark_tradeoff.png")

    orig_threshold = cfg.ALERT_THRESHOLD
    orig_log_monitor = cfg.LOG_MONITOR
    orig_blocklist = cfg.BLOCKLIST_FILE
    orig_log_file = cfg.LOG_FILE

    ui.header("RansomGuard 벤치마크", [
        f"파일 {file_count}개 + 미끼 {len(cfg.CANARY_NAMES)}개",
        f"임계값 {thresholds}",
        f"반복 {repeats}회",
    ])

    tmp_dir = tempfile.TemporaryDirectory()
    try:
        # 운영용 blocked_processes.json 및 log.jsonl 과 완전 격리
        cfg.BLOCKLIST_FILE = Path(tmp_dir.name) / "blocked_processes.json"
        cfg.BLOCKLIST_FILE.write_text("[]\n", encoding="utf-8")
        cfg.LOG_FILE = Path(tmp_dir.name) / "benchmark_log.jsonl"
        _reset_logger_cache()

        # 1) 초기 데이터셋 생성 및 깨끗한 기준 백업 생성 (기존 잠금 해제 후 재생성 및 재잠금)
        setup_test_files.main(count=file_count)
        backup.unlock_vault()
        backed = backup.create_snapshot()
        expected_manifest = backup.load_manifest()
        ui.event("ok", "기준 백업", f"{backed}개 파일 스냅샷 생성 완료")

        scenarios = _build_scenarios(delay=delay, benign_count=benign_count)
        rows = []
        total_trials = len(thresholds) * len(scenarios) * repeats
        idx = 0

        for th in thresholds:
            for sc in scenarios:
                for rep in range(1, repeats + 1):
                    idx += 1
                    cfg.BLOCKLIST_FILE.write_text("[]\n", encoding="utf-8")
                    ui.event("info", f"측정 {idx}/{total_trials}",
                             f"threshold={th}  scenario={sc['name']}  ({rep}/{repeats})")
                    row = _run_single_trial(th, sc, repeat_idx=rep, expected_manifest=expected_manifest)
                    rows.append(row)
                    status = "경보" if row["alerted"] else "미탐/통과"
                    ui.note(
                        f"결과: {status} | 모드 {row['entropy_mode'] or '-'} | "
                        f"지연 {row['detect_latency_ms'] or '-'} ms | "
                        f"피해 파일 {row['affected_files_count']}개 | 복구율 {row['recovery_rate_pct']}%"
                    )

        _reset_watch_dir(expected_manifest=expected_manifest)

        save_csv(rows, csv_out)
        ui.event("ok", "CSV 저장", str(csv_out.name))

        generate_tradeoff_chart(rows, png_out)
        ui.event("ok", "그래프 저장", str(png_out.name))

        summary_rows = []
        for th in thresholds:
            th_rows = [r for r in rows if r["threshold"] == th]
            benign_rows = [r for r in th_rows if not r["is_attack"]]
            attack_rows = [r for r in th_rows if r["is_attack"]]
            fpr = (100.0 * sum(1 for r in benign_rows if r["alerted"]) / len(benign_rows)) if benign_rows else 0.0
            tpr = (100.0 * sum(1 for r in attack_rows if r["alerted"]) / len(attack_rows)) if attack_rows else 0.0
            latencies = [r["detect_latency_ms"] for r in attack_rows if r["alerted"] and r["detect_latency_ms"] != ""]
            blast_vals = [r["affected_files_count"] for r in attack_rows]
            summary_rows.append([
                th,
                f"{tpr:.1f}%",
                f"{fpr:.1f}%",
                _fmt_mean_std(latencies, " ms"),
                _fmt_mean_std(blast_vals, "개"),
            ])
        ui.table(["임계값", "탐지율(TPR)", "오탐률(FPR)", "탐지 지연(mean±std)", "피해 파일(mean±std)"], summary_rows)
        return rows
    finally:
        cfg.ALERT_THRESHOLD = orig_threshold
        cfg.LOG_MONITOR = orig_log_monitor
        cfg.BLOCKLIST_FILE = orig_blocklist
        cfg.LOG_FILE = orig_log_file
        _reset_logger_cache()
        tmp_dir.cleanup()


def generate_ablation_chart(rows, png_path):
    """모델 구성별 탐지율(TPR %)과 평균±표준편차 피해 파일 수(Blast Radius) 비교 막대 그래프 생성."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams["font.family"] = ["Malgun Gothic", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    model_names = [name for name, _ in ABLATION_MODELS]
    tpr_values = []
    blast_means = []
    blast_stds = []

    for m in model_names:
        m_rows = [r for r in rows if r["model"] == m]
        attack_rows = [r for r in m_rows if r["is_attack"]]
        tpr = (100.0 * sum(1 for r in attack_rows if r["alerted"]) / len(attack_rows)) if attack_rows else 0.0
        mean_b, std_b = _mean_std([r["affected_files_count"] for r in attack_rows])
        tpr_values.append(round(tpr, 1))
        blast_means.append(round(mean_b or 0.0, 1))
        blast_stds.append(round(std_b or 0.0, 1))

    fig, ax1 = plt.subplots(figsize=(10.5, 5.6))
    x = list(range(len(model_names)))
    width = 0.35

    tpr_color = "#2E8B57"
    blast_color = "#D9534F"

    bars1 = ax1.bar(
        [xi - width / 2 for xi in x],
        tpr_values,
        width=width,
        color=tpr_color,
        alpha=0.85,
        label="Detection Rate TPR (%)",
    )
    ax1.set_xlabel("Model Configuration (Feature Ablation)", fontsize=11)
    ax1.set_ylabel("Detection Rate TPR (%)", color=tpr_color, fontsize=11)
    ax1.set_xticks(x)
    ax1.set_xticklabels(model_names, fontsize=10)
    ax1.set_ylim(0, 118)
    ax1.tick_params(axis="y", labelcolor=tpr_color)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    for bar, val in zip(bars1, tpr_values):
        ax1.annotate(
            f"{val:.1f}%",
            xy=(bar.get_x() + bar.get_width() / 2, val),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9,
            color=tpr_color,
            fontweight="bold",
        )

    ax2 = ax1.twinx()
    bars2 = ax2.bar(
        [xi + width / 2 for xi in x],
        blast_means,
        yerr=blast_stds,
        capsize=4,
        width=width,
        color=blast_color,
        alpha=0.85,
        label="Avg Blast Radius (Affected Files, mean±std)",
    )
    ax2.set_ylabel("Avg Blast Radius (Affected Files)", color=blast_color, fontsize=11)
    max_y2 = max((m + s for m, s in zip(blast_means, blast_stds)), default=0)
    ax2.set_ylim(0, max(20, max_y2 * 1.25))
    ax2.tick_params(axis="y", labelcolor=blast_color)

    for bar, mean_val, std_val in zip(bars2, blast_means, blast_stds):
        ax2.annotate(
            f"{mean_val:.1f}",
            xy=(bar.get_x() + bar.get_width() / 2, mean_val + std_val),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9,
            color=blast_color,
            fontweight="bold",
        )

    plt.title("RansomGuard Ablation Study (Threshold=80): TPR vs Avg Blast Radius", fontsize=12.5, pad=14)

    h1, l1 = ax1.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax1.legend(h1 + h2, l1 + l2, loc="upper center", frameon=True, ncol=2)

    fig.tight_layout()
    fig.savefig(png_path, dpi=150)
    plt.close(fig)


def run_ablation(threshold=80, file_count=DEFAULT_FILE_COUNT, delay=DEFAULT_DELAY,
                 benign_count=DEFAULT_BENIGN_COUNT, repeats=DEFAULT_REPEATS,
                 csv_path=None, png_path=None):
    """
    최적 임계값(기본 80점) 고정 상태에서 4가지 탐지 피처의 개별 기여도를 측정한다.
    - 일반 시나리오: 2KB 더미 파일 × file_count + 미끼 2개
    - attack_partial_4kb: 96KB 더미 파일 × file_count + 미끼 2개 (--evade-canary --partial)
      → 실제 entropy_mode="header_4kb" 탐지 여부를 정량 검증한다.
    """
    repeats = max(1, int(repeats))
    csv_out = Path(csv_path) if csv_path else (cfg.BASE_DIR / "ablation_results.csv")
    png_out = Path(png_path) if png_path else (cfg.BASE_DIR / "ablation_study.png")

    orig_threshold = cfg.ALERT_THRESHOLD
    orig_log_monitor = cfg.LOG_MONITOR
    orig_blocklist = cfg.BLOCKLIST_FILE
    orig_log_file = cfg.LOG_FILE
    orig_weights = dict(cfg.WEIGHTS)

    ui.header("RansomGuard Ablation Study", [
        f"임계값 {threshold} 고정",
        f"파일 {file_count}개 + 미끼 {len(cfg.CANARY_NAMES)}개",
        f"모델 {len(ABLATION_MODELS)}종",
        f"반복 {repeats}회",
    ])

    tmp_dir = tempfile.TemporaryDirectory()
    try:
        # 운영용 blocked_processes.json 및 log.jsonl 과 완전 격리
        cfg.BLOCKLIST_FILE = Path(tmp_dir.name) / "blocked_processes.json"
        cfg.BLOCKLIST_FILE.write_text("[]\n", encoding="utf-8")
        cfg.LOG_FILE = Path(tmp_dir.name) / "ablation_log.jsonl"
        _reset_logger_cache()

        scenarios = _build_ablation_scenarios(delay=delay, benign_count=benign_count)
        standard_scenarios = [s for s in scenarios if s["dataset"] == "standard"]
        large_scenarios = [s for s in scenarios if s["dataset"] == "large_96kb"]

        rows = []
        total_trials = len(ABLATION_MODELS) * len(scenarios) * repeats
        idx = 0

        # 데이터셋을 2단계(일반 2KB → 부분 암호화용 96KB)로 나눠 스냅샷 재생성 비용 최소화
        dataset_phases = [
            ("일반 2KB 데이터셋", setup_test_files.MIN_FILE_BYTES, standard_scenarios),
            ("대용량 96KB 데이터셋 (header_4kb 검증)", PARTIAL_FILE_BYTES, large_scenarios),
        ]

        expected_manifest = None
        for phase_label, min_bytes, phase_scenarios in dataset_phases:
            if not phase_scenarios:
                continue
            ui.event("info", "데이터셋 준비", phase_label)
            setup_test_files.main(count=file_count, min_bytes=min_bytes)
            backup.unlock_vault()
            backed = backup.create_snapshot()
            expected_manifest = backup.load_manifest()
            ui.event("ok", "기준 백업", f"{backed}개 파일 스냅샷 생성 완료")

            for model_name, removed_feature in ABLATION_MODELS:
                cfg.WEIGHTS.clear()
                cfg.WEIGHTS.update(orig_weights)
                if removed_feature is not None:
                    cfg.WEIGHTS[removed_feature] = 0

                for sc in phase_scenarios:
                    for rep in range(1, repeats + 1):
                        idx += 1
                        cfg.BLOCKLIST_FILE.write_text("[]\n", encoding="utf-8")
                        ui.event("info", f"실험 {idx}/{total_trials}",
                                 f"[{model_name}] {sc['name']} ({rep}/{repeats})")
                        row = _run_single_trial(
                            threshold, sc, repeat_idx=rep, expected_manifest=expected_manifest
                        )
                        row_with_model = {"model": model_name, **row}
                        rows.append(row_with_model)
                        status = "경보" if row["alerted"] else "미탐/통과"
                        ui.note(
                            f"결과: {status} | 모드 {row['entropy_mode'] or '-'} | "
                            f"지연 {row['detect_latency_ms'] or '-'} ms | "
                            f"피해 파일 {row['affected_files_count']}개 | 복구율 {row['recovery_rate_pct']}%"
                        )

        # 종료 시 표준 2KB 환경으로 깨끗이 복구해 둔다
        setup_test_files.main(count=file_count, min_bytes=setup_test_files.MIN_FILE_BYTES)
        backup.unlock_vault()
        backup.create_snapshot()

        # 모델 순서대로 정렬해 CSV 저장
        model_order = {name: i for i, (name, _) in enumerate(ABLATION_MODELS)}
        scenario_order = {s["name"]: i for i, s in enumerate(scenarios)}
        rows.sort(key=lambda r: (model_order[r["model"]], scenario_order[r["scenario"]], r["repeat"]))

        save_csv(rows, csv_out, fieldnames=ABLATION_CSV_FIELDS)
        ui.event("ok", "CSV 저장", str(csv_out.name))

        generate_ablation_chart(rows, png_out)
        ui.event("ok", "그래프 저장", str(png_out.name))

        summary_rows = []
        for model_name, _ in ABLATION_MODELS:
            m_rows = [r for r in rows if r["model"] == model_name]
            attack_rows = [r for r in m_rows if r["is_attack"]]
            benign_rows = [r for r in m_rows if not r["is_attack"]]
            tpr = (100.0 * sum(1 for r in attack_rows if r["alerted"]) / len(attack_rows)) if attack_rows else 0.0
            fpr = (100.0 * sum(1 for r in benign_rows if r["alerted"]) / len(benign_rows)) if benign_rows else 0.0
            latencies = [r["detect_latency_ms"] for r in attack_rows if r["alerted"] and r["detect_latency_ms"] != ""]
            blast_vals = [r["affected_files_count"] for r in attack_rows]
            partial_modes = sorted({
                r["entropy_mode"] for r in attack_rows
                if r["scenario"] == "attack_partial_4kb" and r["entropy_mode"]
            })
            summary_rows.append([
                model_name,
                f"{tpr:.1f}%",
                f"{fpr:.1f}%",
                _fmt_mean_std(latencies, " ms"),
                _fmt_mean_std(blast_vals, "개"),
                ", ".join(partial_modes) or "-",
            ])

        ui.table(
            ["모델 구성", "탐지율(TPR)", "오탐률(FPR)", "탐지 지연(mean±std)", "피해 파일(mean±std)", "partial 모드"],
            summary_rows,
        )
        return rows
    finally:
        cfg.WEIGHTS.clear()
        cfg.WEIGHTS.update(orig_weights)
        cfg.ALERT_THRESHOLD = orig_threshold
        cfg.LOG_MONITOR = orig_log_monitor
        cfg.BLOCKLIST_FILE = orig_blocklist
        cfg.LOG_FILE = orig_log_file
        _reset_logger_cache()
        tmp_dir.cleanup()
