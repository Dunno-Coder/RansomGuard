import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from ransomguard.config import ALERT_THRESHOLD


EVENTS = {
    "backup": "백업",
    "monitor": "파일 감시",
    "canary": "미끼 파일 변경",
    "detect": "위험 점수",
    "alert": "경보",
    "block": "차단 관련",
    "recover_start": "복원 시작",
    "recover": "파일 복원",
    "recover_done": "복원 완료",
    "verify": "무결성 검증",
}

DEFAULT_LOG = Path(__file__).resolve().with_name("log.jsonl")


# 상단 화면만 정돈하며, 로그 읽기·감시·그래프·효과 측정 로직은 유지합니다.
def apply_dashboard_style():
    st.markdown("""
    <style>
      .block-container {
        max-width: 1500px;
        /* Streamlit의 상단 고정 헤더에 제목이 가려지지 않도록 충분한 여백 확보 */
        padding-top: 4.5rem;
        padding-bottom: 2.5rem;
      }
      .rg-brand {
        margin: 0;
        font-size: clamp(1.7rem, 2.6vw, 2.2rem);
        font-weight: 750;
        letter-spacing: -0.045em;
        line-height: 1.2;
        color: var(--text-color);
      }
      .rg-subtitle {
        font-size: 0.87rem;
        color: var(--text-color);
        opacity: 0.63;
        margin-top: 0.35rem;
        margin-bottom: 0.75rem;
      }
      .rg-status {
        text-align: right;
        font-size: 0.86rem;
        font-weight: 600;
        padding-top: 0.25rem;
        white-space: nowrap;
      }
      .rg-status-dot {
        display: inline-block;
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #279879;
        margin-right: 7px;
      }
      .rg-status-dot.off { background: #a2a6ad; }
      .rg-refresh {
        text-align: right;
        font-size: 0.77rem;
        opacity: 0.6;
        margin-top: 0.32rem;
        white-space: nowrap;
      }
      .rg-section-title {
        margin: 0.35rem 0 0;
        font-size: 1.18rem;
        font-weight: 700;
        letter-spacing: -0.025em;
      }
      .rg-divider {
        margin: 0.45rem 0 0.65rem;
        height: 1px;
        background: color-mix(in srgb, var(--text-color) 12%, transparent);
      }
      div[data-testid="stMetric"] {
        padding: 0.2rem 0.15rem;
      }
      div[data-testid="stMetricLabel"] { font-size: 0.86rem; }
      @media (max-width: 700px) {
        .rg-status, .rg-refresh { text-align: left; }
      }
    </style>
    """, unsafe_allow_html=True)


def compact_choice(label, options, default, key):
    """새 Streamlit에서는 세그먼트, 구버전에서는 가로 라디오로 표시."""
    if hasattr(st, "segmented_control"):
        return st.segmented_control(
            label, options, default=default, key=key,
            label_visibility="collapsed",
        ) or default
    return st.radio(
        label, options, index=options.index(default), horizontal=True,
        label_visibility="collapsed", key=key,
    )



def file_version(path):
    try:
        info = path.stat()
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return ("error", str(exc))


def read_log(path, version):
    key = str(path)
    states = st.session_state.setdefault("log_readers", {})
    previous = states.get(key)
    if previous and previous["version"] == version:
        return previous["records"], previous["skipped"]
    reset = previous is None
    with open(path, "rb") as source:
        info = os.fstat(source.fileno())
        actual = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        if previous:
            reset = (actual[:2] != previous["version"][:2]
                     or actual[2] <= previous["offset"])
            if not reset:
                source.seek(0)
                head = source.read(len(previous["head"]))
                source.seek(max(0, previous["offset"] - len(previous["tail"])))
                tail = source.read(len(previous["tail"]))
                reset = head != previous["head"] or tail != previous["tail"]
        state = ({"records": [], "skipped": 0, "offset": 0, "pending": b"",
                  "line": 0, "generation": (previous["generation"] + 1 if previous else 0)}
                 if reset else previous)
        source.seek(state["offset"])
        chunk = source.read(max(0, actual[2] - state["offset"]))
        state["offset"] += len(chunk)
        lines = (state["pending"] + chunk).split(b"\n")
        state["pending"] = lines.pop()
        for line in lines:
            state["line"] += 1
            if not line.strip():
                continue
            try:
                event = json.loads(line.decode("utf-8-sig"))
                if not isinstance(event, dict) or not isinstance(event.get("event"), str):
                    raise ValueError("Invalid event")
                event["line"] = state["line"]
                state["records"].append(event)
            except (UnicodeError, ValueError):
                state["skipped"] += 1
        source.seek(0)
        state["head"] = source.read(min(128, state["offset"]))
        source.seek(max(0, state["offset"] - 128))
        state["tail"] = source.read(min(128, state["offset"]))
    state["version"] = actual
    states[key] = state
    return state["records"], state["skipped"]








def time_axis(frame):
    # 긴 로그 구간에 대해 초 단위 tickCount.step을 지나치게 크게 계산하면
    # Altair/Vega 시간축 렌더링이 비정상적으로 동작할 수 있으므로
    # 적절한 개수의 눈금을 자동 선택하도록 한다.
    return alt.X(
        "시각:T", title="시간",
        axis=alt.Axis(format="%m-%d %H:%M:%S",
                      tickCount=6,
                      labelOverlap=True),
    )


def live_log(records, scope):
    starts = [index for index, row in enumerate(records)
              if row["event"] == "monitor"
              and str(row.get("reason", "")).startswith("감시 시작")]
    visible = records[starts[-1]:] if starts and scope == "최근 감시 구간" else records
    if starts:
        st.caption("최근 감시 구간은 마지막 감시 시작부터 현재까지입니다." if scope == "최근 감시 구간"
                   else "전체 기록을 표시합니다. 이전 감시 실행의 로그도 포함됩니다.")
    else:
        st.caption("감시 시작 기록이 없어 전체 기록을 표시합니다.")
    alerts = [row for row in visible if row["event"] == "alert"]
    blocks = [row for row in visible if row["event"] == "block"]
    successes = [
        row for row in blocks
        if any(word in str(row.get("reason", "")) for word in
               ("종료 완료", "재실행 차단:", "강제 종료 완료"))
        and not any(word in str(row.get("reason", "")) for word in
                    ("실패", "연습 모드", "차단 해제"))
    ]
    restores = [row for row in visible if row["event"] == "recover_done"]
    verifies = [row for row in visible if row["event"] == "verify"]
    verification = verifies[-1] if verifies else {}
    result = verification.get("risk_score")
    metrics = st.columns(4, gap="small")
    metric_data = [
        ("경보", len(alerts)),
        ("차단 성공 기록", len(successes)),
        ("최근 복원 수", restores[-1].get("restored", "—") if restores else "—"),
        ("복원 파일 검증", "—" if result is None else ("통과" if result == 0 else "실패")),
    ]
    for col, (label, value) in zip(metrics, metric_data):
        with col:
            with st.container(border=True):
                st.metric(label, value)
    if verification:
        st.caption(f'{verification.get("time", "")} · {verification.get("reason", "")}')

    df = pd.DataFrame(visible)
    for key in ("time", "risk_score", "reason", "file"):
        if key not in df:
            df[key] = None
    df["시각"] = pd.to_datetime(df["time"], errors="coerce", format="mixed")
    df["점수"] = pd.to_numeric(df["risk_score"], errors="coerce")
    df["이벤트"] = df["event"].map(EVENTS).fillna(df["event"])
    timed = df.dropna(subset=["시각"]).sort_values(["시각", "line"])
    invalid_times = int(df["시각"].isna().sum())
    if invalid_times:
        st.caption(f"시각을 해석할 수 없는 {invalid_times}건은 시간 그래프에서 제외됩니다.")

    left, right = st.columns(2)
    with left:
        st.subheader("시간별 위험 점수")
        danger = timed[timed["event"].isin(["detect", "alert"])].dropna(subset=["점수"]).tail(1000)
        if danger.empty:
            st.info("탐지 점수 기록을 기다리는 중입니다.")
        else:
            base = alt.Chart(danger).encode(
                x=time_axis(danger),
                y=alt.Y("점수:Q", title="위험 점수"),
                tooltip=[alt.Tooltip("시각:T", format="%H:%M:%S"), "점수:Q", "이벤트:N", "reason:N"],
            )
            line = base.mark_line(point=True, color="#7356d8").encode(order="line:Q")
            markers = base.transform_filter(alt.datum.event == "alert").mark_point(
                color="#dc3545", size=100, filled=True)
            rule = alt.Chart(pd.DataFrame({"기준선": [ALERT_THRESHOLD]})).mark_rule(
                color="#dc3545", strokeDash=[5, 4]).encode(y="기준선:Q")
            st.altair_chart((line + markers + rule).properties(height=250), use_container_width=True)
            st.caption(f"빨간 점은 경보 · 점선은 현재 경보 기준 {ALERT_THRESHOLD}점 · 최근 1,000건")
    with right:
        st.subheader("초당 파일 변경 수")
        changes = timed[(timed["event"] == "monitor")
                        & timed["file"].fillna("").astype(str).str.strip().ne("")]
        if changes.empty:
            st.info("파일 변경 기록을 기다리는 중입니다.")
        else:
            counts = changes.groupby(changes["시각"].dt.floor("s")).size().rename("변경 알림 수").reset_index()
            st.altair_chart(alt.Chart(counts).mark_bar(color="#3c9a91").encode(
                x=time_axis(counts),
                y=alt.Y("변경 알림 수:Q"),
                tooltip=[alt.Tooltip("시각:T", format="%H:%M:%S"), "변경 알림 수:Q"]
            ).properties(height=250), use_container_width=True)
        st.caption("동일 파일의 반복 알림과 복원 중 변경도 포함됩니다. --quiet 실행 시 기록이 생략됩니다.")

    st.subheader("탐지·대응 타임라인")
    timeline = timed[timed["event"].isin(["alert", "block", "recover_start", "recover_done", "verify"])].tail(300)
    if timeline.empty:
        st.info("경보·대응 기록을 기다리는 중입니다.")
    else:
        st.altair_chart(alt.Chart(timeline).mark_circle(size=110).encode(
            x=time_axis(timeline),
            y=alt.Y("이벤트:N", sort=["경보", "차단 관련", "복원 시작", "복원 완료", "무결성 검증"], title=None),
            color=alt.Color("이벤트:N", legend=None),
            tooltip=[alt.Tooltip("시각:T", format="%Y-%m-%d %H:%M:%S"), "이벤트:N", "line:Q", "reason:N"],
        ).properties(height=220), use_container_width=True)
        st.caption("최근 300건 · 차단 단계에는 실패·해제 기록도 포함됩니다. 점 위에 마우스를 올려 결과를 확인하세요.")

    left, right = st.columns(2)
    with left:
        st.subheader("이벤트별 발생 건수")
        counts = df.groupby("이벤트").size().rename("건수").reset_index()
        st.altair_chart(alt.Chart(counts).mark_bar(color="#7356d8").encode(
            x="건수:Q", y=alt.Y("이벤트:N", sort="-x", title=None),
            tooltip=["이벤트:N", "건수:Q"],
        ).properties(height=260), use_container_width=True)
    with right:
        st.subheader("복원 후 무결성 검증")
        total, matched = verification.get("total"), verification.get("matched")
        if (isinstance(total, (int, float)) and isinstance(matched, (int, float))
                and 0 <= matched <= total and total > 0):
            verification_data = pd.DataFrame({
                "결과": ["일치", "미일치·누락"], "파일 수": [matched, total - matched]})
            st.altair_chart(alt.Chart(verification_data).mark_arc(innerRadius=65).encode(
                theta="파일 수:Q",
                color=alt.Color("결과:N", scale=alt.Scale(
                    domain=["일치", "미일치·누락"], range=["#3c9a91", "#dc3545"])),
                tooltip=["결과:N", "파일 수:Q"],
            ).properties(height=220), use_container_width=True)
            st.caption(f"백업 기준 {int(total)}개 중 {int(matched)}개 일치. 추가 파일 유무는 위 검증 결과와 사유에서 확인하세요.")
        else:
            st.info("파일 수가 포함된 검증 결과를 기다리는 중입니다.")

    records = visible
    st.subheader("이벤트 로그")
    kinds = sorted({row["event"] for row in records})
    filter_col, limit_col = st.columns([3, 1])
    selected = filter_col.multiselect(
        "이벤트 필터", kinds, format_func=lambda name: EVENTS.get(name, name),
        placeholder="전체 이벤트",
    )
    limit = limit_col.selectbox("표시 건수", [100, 300, 1000, 5000])
    filtered = [row for row in records if not selected or row["event"] in selected]
    table = [
        {
            "줄": row["line"],
            "시각": row.get("time", ""),
            "이벤트": row["event"],
            "파일": row.get("file", ""),
            "위험 점수": row.get("risk_score"),
            "프로세스": row.get("process"),
            "PID": row.get("pid"),
            "복원 수": row.get("restored"),
            "상세": row.get("reason", ""),
        }
        for row in reversed(filtered[-limit:])
    ]
    st.caption(f"최근 기록부터 표시 · 현재 {len(table):,} / 필터 결과 {len(filtered):,}건")
    st.dataframe(table, hide_index=True, use_container_width=True)



@st.cache_data(max_entries=1, show_spinner=False)
def read_blocked(path, version):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def blocked_view(path, version):
    st.subheader("차단 목록 분석")
    st.caption(str(path))
    try:
        entries = read_blocked(path, version)
        if not isinstance(entries, list) or any(not isinstance(row, dict) for row in entries):
            raise ValueError("JSON 객체 배열이 필요합니다.")
    except FileNotFoundError:
        st.info("아직 차단 목록 파일이 없습니다.")
        return
    except (OSError, UnicodeError, ValueError) as exc:
        st.warning(f"차단 목록을 읽을 수 없습니다. 다음 갱신 때 다시 확인합니다. {exc}")
        return

    st.metric("현재 등록된 차단 대상", len(entries))
    st.caption(
        "차단 목록은 재실행 감시 대상으로 등록된 기록입니다. "
        "실제 종료·복원 성공 여부는 실시간 로그의 block·recover_done·verify 이벤트에서 확인하세요."
    )
    if not entries:
        st.info("등록된 차단 대상이 없습니다.")
        return

    columns = {
        "time": "등록 시각", "name": "프로세스", "pid": "등록 당시 PID",
        "target": "차단 대상 파일", "risk_score": "위험 점수",
        "children_killed": "함께 종료한 자식 수", "size": "파일 크기(bytes)",
        "sha256": "SHA-256", "exe": "실행 파일", "cmdline": "실행 명령",
    }
    # CSV 내보내기 및 원본 상세 내용은 축약하지 않습니다.
    full_table = pd.DataFrame(entries).reindex(columns=list(columns)).rename(columns=columns)

    def filename(value):
        """Windows 전체 경로도 실행 환경에 상관없이 파일명으로 표시."""
        if not value:
            return "—"
        text = str(value).rstrip("\\/")
        return Path(text.replace("\\", "/")).name or text

    def clip_label(value, length=38):
        value = str(value)
        return value if len(value) <= length else value[:length - 1] + "…"

    display_rows = []
    chart_rows = []
    for index, entry in enumerate(entries, start=1):
        target = entry.get("target") or ""
        name = filename(target)
        score = pd.to_numeric(entry.get("risk_score"), errors="coerce")
        size = pd.to_numeric(entry.get("size"), errors="coerce")
        timestamp = str(entry.get("time") or "—").replace("T", " ")[:19]
        display_rows.append({
            "등록 시각": timestamp,
            "프로세스": entry.get("name") or "—",
            "PID": entry.get("pid"),
            "파일명": clip_label(name),
            "위험 점수": score,
            "자식 종료": entry.get("children_killed"),
            "파일 크기(KB)": round(float(size) / 1024, 1) if pd.notna(size) else None,
        })
        if pd.notna(score):
            chart_rows.append({
                "대상": f"{index}. {clip_label(name, 28)}",
                "위험 점수": float(score),
                "전체 경로": target,
                "프로세스": entry.get("name") or "—",
                "PID": str(entry.get("pid") or "—"),
            })

    st.dataframe(
        pd.DataFrame(display_rows),
        hide_index=True,
        use_container_width=True,
    )
    st.download_button(
        "차단 목록 CSV", full_table.to_csv(index=False).encode("utf-8-sig"),
        "blocked_processes.csv", "text/csv",
    )

    # 경로와 해시는 테이블에서 제거하는 대신 상세보기에서 원문을 그대로 제공합니다.
    with st.expander("전체 파일 경로 · SHA-256 상세 보기"):
        selected = st.selectbox(
            "차단 대상 선택",
            range(len(entries)),
            format_func=lambda i: (
                f"{i + 1}. {filename(entries[i].get('target'))} "
                f"(PID {entries[i].get('pid', '—')})"
            ),
        )
        chosen = entries[selected]
        st.markdown("**차단 대상 파일 전체 경로**")
        st.code(str(chosen.get("target") or "기록 없음"), language=None)
        st.markdown("**SHA-256**")
        st.code(str(chosen.get("sha256") or "기록 없음"), language=None)
        st.markdown("**실행 파일 경로**")
        st.code(str(chosen.get("exe") or "기록 없음"), language=None)
        st.markdown("**실행 명령**")
        st.code(str(chosen.get("cmdline") or "기록 없음"), language=None)

    chart = pd.DataFrame(chart_rows)
    if not chart.empty:
        st.subheader("차단 대상별 등록 당시 위험 점수")
        st.caption("파일명을 기준으로 비교하며, 막대에 마우스를 올리면 전체 경로가 표시됩니다.")
        # 세로 막대는 폭을 고정해 대상이 1개여도 과도하게 넓어지지 않게 합니다.
        chart = chart.sort_values("위험 점수", ascending=False).head(15)
        bar = alt.Chart(chart).mark_bar(
            size=18, cornerRadiusTopLeft=3, cornerRadiusTopRight=3,
            color="#3b82f6"
        ).encode(
            x=alt.X(
                "대상:N", title="차단 대상 파일", sort="-y",
                axis=alt.Axis(labelAngle=-25, labelLimit=150),
            ),
            y=alt.Y(
                "위험 점수:Q", title="위험 점수",
                scale=alt.Scale(domain=[0, 100], nice=False),
                axis=alt.Axis(values=[0, 20, 40, 60, 80, 100], grid=True),
            ),
            tooltip=["대상:N", "위험 점수:Q", "프로세스:N", "PID:N", "전체 경로:N"],
        )
        st.altair_chart(
            bar.properties(height=280),
            use_container_width=True,
        )
        if len(chart_rows) > 15:
            st.caption("위험 점수 상위 15개 항목만 그래프로 표시합니다. 전체 항목은 위 표에서 확인하세요.")

    with st.expander("원본 JSON"):
        st.json(entries)



def inspect_log_integrity(path):
    """Validate a stable byte snapshot with the project's CLI verifier."""
    from ransomguard.logger import verify_log_chain

    before = file_version(path)
    if before is None:
        return {"state": "missing", "reason": "로그 파일이 없습니다."}
    try:
        raw = path.read_bytes()
        if file_version(path) != before:
            return {"state": "busy", "reason": "검사 중 로그가 변경됐습니다. 기록이 끝난 뒤 다시 검사하세요."}
        if raw and not raw.endswith(b"\n"):
            return {"state": "pending", "reason": "마지막 줄이 완성되지 않았습니다. 기록 중이거나 파일 끝이 잘렸을 수 있어 통과로 판정하지 않습니다."}
        with tempfile.TemporaryDirectory(prefix="ransomguard_verify_") as folder:
            snapshot = Path(folder) / "log.jsonl"
            snapshot.write_bytes(raw)
            result = verify_log_chain(snapshot)
    except (OSError, UnicodeError, ValueError) as exc:
        return {"state": "error", "reason": f"검증을 완료할 수 없습니다. {exc}"}
    result["state"] = "verified" if result["ok"] else "invalid"
    if result["ok"] and result["total"] == 0:
        result["state"] = "empty"
    result["version"] = before
    result["checked_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return result


def integrity_view(path):
    st.subheader("로그 무결성 검증")
    st.caption("log.jsonl 전체의 prev_hash 연결과 record_hash를 검사합니다. main.py verify-log와 같은 검증 함수를 사용합니다.")
    key = "integrity_result_" + str(path.resolve())
    if st.button("로그 전체 검사", type="primary"):
        with st.spinner("전체 로그의 해시 체인을 검사하고 있습니다."):
            st.session_state[key] = inspect_log_integrity(path)
    result = st.session_state.get(key)
    if result is None:
        st.info("로그 전체 검사를 누르면 현재 파일을 검사합니다.")
        return
    state = result["state"]
    stale = "version" in result and file_version(path) != result["version"]
    if stale:
        st.warning("검사 이후 로그 파일이 변경됐습니다. 아래는 이전 검사 결과이며, 현재 파일은 다시 검사해야 합니다.")
    if state == "verified":
        st.success("검사 당시 해시 체인 일치 · VERIFIED" if stale else "로그 해시 체인 일치 · VERIFIED")
    elif state == "invalid":
        st.error("검사 당시 무결성 이상 발견" if stale else "로그 무결성 이상 발견")
    elif state == "empty":
        st.info("검사할 로그 레코드가 없습니다.")
    else:
        st.warning(result["reason"])
        return
    cols = st.columns(3)
    cols[0].metric("검증 통과 레코드 수", result.get("total", 0))
    cols[1].metric("최초 문제 줄", result.get("tampered_line") or "—")
    cols[2].metric("검증 시각", result["checked_at"])
    st.write(result["reason"])
    st.caption("검사는 선택한 감시 구간과 관계없이 전체 로그에 적용됩니다. 해시 필드가 없는 이전 형식의 로그도 이상으로 표시될 수 있습니다.")
    st.caption("해시 체인의 내부 일치 여부를 확인합니다. 외부에 보관한 기준 해시가 없어 전체 체인 재작성이나 정상 레코드 경계에서의 끝부분 삭제를 모두 입증할 수는 없습니다.")
    st.caption("blocked_processes.json의 sha256은 차단 대상 식별값입니다. 차단 목록 JSON 자체를 검증하는 해시 체인은 포함돼 있지 않습니다.")


def main():
    st.set_page_config(page_title="RansomGuard", page_icon="🛡️", layout="wide")
    apply_dashboard_style()
    shared_logs = os.environ.get("RANSOMGUARD_LOG_DIR")
    log_path = Path(shared_logs) / DEFAULT_LOG.name if shared_logs else DEFAULT_LOG
    blocked_path = log_path.with_name("blocked_processes.json")
    versions = (file_version(log_path), file_version(blocked_path))

    brand_col, status_col = st.columns([4, 1.3], gap="small")
    with brand_col:
        st.markdown(
            '<div class="rg-brand">🛡️ RansomGuard</div>'
            '<div class="rg-subtitle">실시간 파일 행위 탐지 및 복구 모니터링</div>',
            unsafe_allow_html=True,
        )
    with status_col:
        if versions[0] is not None and versions[0][0] != "error":
            status_text = "공유 로그 인식됨" if shared_logs else "로그 파일 인식됨"
            status_class = "rg-status-dot"
        else:
            status_text = "로그 파일 대기 중"
            status_class = "rg-status-dot off"
        st.markdown(
            f'<div class="rg-status"><span class="{status_class}"></span>{status_text}</div>'
            f'<div class="rg-refresh">화면 갱신 {datetime.now():%H:%M:%S}</div>',
            unsafe_allow_html=True,
        )

    st.markdown('<div class="rg-divider"></div>', unsafe_allow_html=True)
    if shared_logs:
        st.caption(f"로그 폴더 {log_path.parent}")
    # 기존 브라우저 세션에서 제거된 메뉴가 선택된 경우 첫 화면으로 전환
    if st.session_state.get("rg_view") == "효과 측정":
        st.session_state["rg_view"] = "실시간 로그"
    view = compact_choice(
        "화면", ["실시간 로그", "차단 목록", "로그 무결성"],
        default="실시간 로그", key="rg_view",
    )

    # 분석 범위 위젯을 로그 및 차트 출력 함수 밖에 배치하여,
    # 전체 기록을 선택하거나 로그가 갱신되어도 선택창이 안정적으로 유지되도록 합니다.
    scope = "최근 감시 구간"
    if view == "실시간 로그":
        title_col, scope_col = st.columns([2.4, 2.1], gap="medium")
        with title_col:
            st.markdown('<div class="rg-section-title">실시간 탐지 현황</div>',
                        unsafe_allow_html=True)
        with scope_col:
            st.caption("분석 범위")
            # 원래의 세그먼트 버튼 디자인을 유지합니다.
            # 화면 전환으로 위젯이 잠시 사라져도 분석 범위 선택은 별도 상태로 보존합니다.
            scope_options = ["최근 감시 구간", "전체 기록"]
            remembered = st.session_state.get(
                "rg_scope_preference",
                st.session_state.get("rg_scope_stable",
                                     st.session_state.get("rg_scope", scope_options[0])),
            )
            if remembered not in scope_options:
                remembered = scope_options[0]
            scope = compact_choice(
                "분석 범위", scope_options,
                default=remembered, key="rg_scope_segmented",
            )
            st.session_state["rg_scope_preference"] = scope

    @st.fragment(run_every=0.2)
    def poll_files():
        current = (file_version(log_path), file_version(blocked_path))
        if current != versions:
            st.rerun()

    poll_files()
    if view == "로그 무결성":
        integrity_view(log_path)
        return
    if view == "차단 목록":
        blocked_view(blocked_path, versions[1])
        return
    try:
        if versions[0] is None:
            st.session_state.setdefault("log_readers", {}).pop(str(log_path), None)
            st.info("로그 파일을 기다리는 중입니다.")
            return
        records, skipped = read_log(log_path, versions[0])
    except OSError as exc:
        st.error(f"로그 파일을 읽을 수 없습니다. {exc}")
        return

    if skipped:
        st.warning(f"형식이 잘못된 로그 {skipped:,}줄을 건너뛰었습니다.")
    if not records:
        st.info("아직 읽을 수 있는 이벤트가 없습니다.")
        return
    live_log(records, scope)


if __name__ == "__main__":
    main()


