"""대시보드 뷰 — zip 업로드 → 안전해제 → 스캔 → 취약점 검토."""
from __future__ import annotations

import csv
import json
import os
import re
import queue
import shutil
import tempfile
import threading
import time
import uuid
import zipfile
from pathlib import Path

from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from ..extract import UnsafeArchive, safe_extract_zip, strip_longpath
from ..i18n import tr
from ..report.finding import Finding
from ..report.sarif import to_sarif
from ..scanner import scan_path
from .models import Scan


def _lang(request) -> str:
    """응답 언어 — 헤더 토글이 심는 쿠키(cpguard_lang)/`?lang=` 로 판별. 기본 ko.

    UI 는 클라이언트 사전으로 번역하지만 룰 메시지·PDF 는 서버 생성이라 여기서 고른다."""
    return "en" if (request.GET.get("lang") or request.COOKIES.get("cpguard_lang")) == "en" else "ko"

def _stds(request, scan=None) -> list[str]:
    """이 요청에 적용할 점검 기준 id 목록.

    `?std=` 가 있으면 그것(쉼표로 여러 개), 없으면 스캔이 진단 시 지정한 기준.
    기준은 결과를 묶어 보여주는 축일 뿐이라, 바꾸려고 다시 스캔할 이유가 없다."""
    from .. import standards as _sm
    raw = request.GET.get("std")
    if raw is not None:
        return [s for s in raw.split(",") if _sm.get(s)]
    return scan.standard_ids if scan is not None else []


# 코드 뷰어용 원본 보관 한도 (DB 비대화 방지)
# 원본 보관 상한 — 대형 프로젝트(수천 파일에 탐지)에서도 뷰어가 원본을 보여줄 수 있게
# 넉넉히. 파일당 1MB, 총 64MB. 대량 모드에서는 페이지에 임베드하지 않고 이슈 선택 시
# 지연 로드(scan_finding_api)하므로 큰 총량도 감당한다.
MAX_SOURCE_BYTES = int(os.environ.get("CPGUARD_MAX_SOURCE_BYTES", str(1_000_000)))
MAX_SOURCES_TOTAL = int(os.environ.get("CPGUARD_MAX_SOURCES_TOTAL", str(64_000_000)))

AUDIT_STATES = ("", "confirmed", "false_positive", "fixed", "deferred")

# ---- 스캔 진행 상태 (백그라운드 스레드 → 진행바 폴링) ----
# 로컬 단일 프로세스 데스크톱 앱이라 메모리 dict 로 충분하다.
# ponytail: 전역 dict + 락. 다중 워커로 가면 캐시/DB 로 옮겨야 한다.
_JOBS: dict[str, dict] = {}
_JOBS_LOCK = threading.Lock()
_JOB_TTL = 3600  # 완료된 잡을 이 시간(초) 뒤 정리


def _job_set(job_id: str, **kw) -> None:
    with _JOBS_LOCK:
        _JOBS.setdefault(job_id, {}).update(kw)


def _job_get(job_id: str) -> dict:
    with _JOBS_LOCK:
        return dict(_JOBS.get(job_id, {}))


def _job_log(job_id: str, msg: str) -> None:
    """구동 상태 로그 한 줄 추가(시각 붙임). 최근 200줄만 유지."""
    line = time.strftime("%H:%M:%S") + "  " + msg
    with _JOBS_LOCK:
        log = _JOBS.setdefault(job_id, {}).setdefault("log", [])
        log.append(line)
        if len(log) > 200:
            del log[: len(log) - 200]


def _async_scan() -> bool:
    """스캔을 백그라운드 스레드로 돌릴지. 실서비스는 True(진행바 위해).
    pytest 중에는 스레드+테스트DB 트랜잭션이 안 맞으므로 동기로 돌린다.
    CPGUARD_SCAN_ASYNC=0 으로 강제 동기도 가능."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return os.environ.get("CPGUARD_SCAN_ASYNC", "1") != "0"


# ---- 배치: 다건 프로젝트를 순차 처리하는 단일 워커 큐 ----
# 담당자가 수백 프로젝트를 한 번에 올릴 때, 프로젝트마다 스레드를 띄우면 스캐너 내부
# 멀티프로세싱과 CPU 가 과구독된다. 전역 FIFO 큐 + 워커 1개로 순차 처리한다.
# ponytail: 인메모리 큐 + 워커 1. 다중 워커/영속 큐가 필요하면 DB·Celery 로.
_QUEUE: "queue.Queue" = queue.Queue()
_BATCHES: dict[str, dict] = {}
_WORKER_STARTED = False
_WORKER_LOCK = threading.Lock()


def _batch_set(batch_id: str, **kw) -> None:
    with _JOBS_LOCK:
        _BATCHES.setdefault(batch_id, {}).update(kw)


def _batch_get(batch_id: str) -> dict:
    with _JOBS_LOCK:
        return dict(_BATCHES.get(batch_id, {}))


def _ensure_worker() -> None:
    """큐 워커 스레드 1개를 lazy 하게 띄운다."""
    global _WORKER_STARTED
    with _WORKER_LOCK:
        if _WORKER_STARTED:
            return
        _WORKER_STARTED = True
        threading.Thread(target=_worker_loop, name="cpguard-scan-worker", daemon=True).start()


def _worker_loop() -> None:
    while True:
        args = _QUEUE.get()
        try:
            if _cancelled(args[0]):      # 대기하는 동안 배치가 중단됐다
                _job_set(args[0], status="cancelled", ended=time.time())
                shutil.rmtree(args[1], ignore_errors=True)
                continue
            _run_scan_job(*args)
        except Exception:  # 워커는 죽지 않는다 — 개별 잡 오류는 _run_scan_job 이 기록
            pass
        finally:
            _QUEUE.task_done()


def _enqueue_scan(args: tuple) -> None:
    _ensure_worker()
    _QUEUE.put(args)


# 압축 프로그램이 끼워 넣는 부산물 — 배치 판정에서 무시한다.
_ARCHIVE_JUNK = re.compile(r"(^__MACOSX/|(^|/)\.DS_Store$|(^|/)Thumbs\.db$)")


def _split_batch_zip(zip_path: Path) -> list[tuple[str, Path]] | None:
    """'zip 안에 프로젝트 zip 여러 개'(배치 zip)면 각 내부 zip 을 개별 프로젝트로 펼친다.

    판정은 "안에 zip 이 있다"가 아니라 "**zip 들만** 있다"로 한다. 전자로 하면 의존성
    캐시를 zip 으로 들고 다니는 프로젝트(yarn PnP 의 .yarn/cache/*.zip 등)를 통째로
    수천 개 프로젝트로 쪼개 버린다 — 실제로 5GB 프로젝트 하나가 1,762건이 됐다.
    배치로 올리는 zip 은 프로젝트 zip 만 담으므로 이 기준으로 충분하다.

    단일 프로젝트로 볼 때는 None 을 돌려준다.
    """
    try:
        with zipfile.ZipFile(zip_path) as zf:
            files = [n for n in zf.namelist()
                     if not n.endswith("/") and not _ARCHIVE_JUNK.search(n)]
            inner = [n for n in files if n.lower().endswith(".zip")]
            # zip 이 아닌 파일이 섞여 있으면 그건 소스가 든 프로젝트다
            if len(inner) < 2 or len(inner) != len(files):
                return None
            out: list[tuple[str, Path]] = []
            for name in inner[:2000]:               # 폭주 방지 상한
                wd = Path(tempfile.mkdtemp(prefix="cpguard_"))
                with zf.open(name) as src, open(wd / "upload.zip", "wb") as dst:
                    shutil.copyfileobj(src, dst)
                out.append((Path(name).name, wd))
            return out
    except zipfile.BadZipFile:
        return None


def _job_prune() -> None:
    now = time.time()
    with _JOBS_LOCK:
        for jid in [j for j, v in _JOBS.items()
                    if v.get("status") in ("done", "error") and now - v.get("ended", now) > _JOB_TTL]:
            _JOBS.pop(jid, None)


class ScanCancelled(Exception):
    """사용자가 진단을 중단했다."""


def _cancelled(job_id: str) -> bool:
    """이 잡(또는 그 잡이 속한 배치)이 중단됐는지."""
    j = _job_get(job_id)
    if j.get("cancel"):
        return True
    bid = j.get("batch_id")
    return bool(bid and _batch_get(bid).get("cancel"))


def _run_scan_job(job_id: str, workdir: Path, zip_name: str,
                  do_triage: bool, provider: str, secrets_only: bool = False,
                  model: str = "", standards: str = "", do_sca: bool = False) -> None:
    """백그라운드 스캔 — 압축 해제 → 진행 콜백과 함께 스캔 → Scan 레코드 생성.

    secrets_only 면 데이터 흐름 축을 건너뛰고 패턴(시크릿·개인정보·설정)만 돈다.
    요청 스레드가 아니라 여기서 workdir 수명을 책임진다(완료 후 정리).
    """
    from django.db import connection
    # 진단 상태 화면의 단계 체크리스트 순서(트리아지는 켰을 때만)
    if secrets_only:
        steps = ["extract", "pattern", "save"]
    else:
        steps = ["extract", "parse", "dataflow"] + (["triage"] if do_triage else []) + ["pattern", "save"]
    if do_sca:
        steps.insert(-1, "sca")
    _job_set(job_id, steps=steps)
    _job_log(job_id, f"업로드 수신: {zip_name}")
    try:
        src_dir = workdir / "src"
        _job_set(job_id, status="running", phase="extract", done=0, total=0, findings=0)
        _job_log(job_id, "압축 해제 중…")
        try:
            n = safe_extract_zip(workdir / "upload.zip", src_dir)
        except UnsafeArchive as e:
            _job_log(job_id, f"거부: 안전하지 않은 아카이브 · {e}")
            _job_set(job_id, status="error", error=f"안전하지 않은 아카이브라 거부했습니다 · {e}", ended=time.time())
            return
        _job_log(job_id, f"압축 해제 완료 · {n}개 파일")
        base = src_dir.resolve()

        _pstate = {"last": None}

        def prog(phase, done, total, nf):
            # 스캐너가 파일마다 부르는 자리 — 중단 신호를 확인하기 좋은 유일한 지점이다.
            if _cancelled(job_id):
                raise ScanCancelled
            if phase == "done":   # 스캐너 종료 신호 — 체크리스트는 save 단계로 이어간다
                return
            _job_set(job_id, status="running", phase=phase, done=done, total=total, findings=nf)
            if phase != _pstate["last"]:
                _pstate["last"] = phase
                start = {"parse": "소스 파싱 시작", "dataflow": "데이터 흐름 분석 시작",
                         "pattern": "패턴 검사 시작"}.get(phase)
                if start:
                    _job_log(job_id, start + (f" · 대상 {total}개" if total else ""))
            elif total and done and done % max(1, total // 4) == 0 and done != total:
                _job_log(job_id, f"  {phase} {done}/{total} …")

        if secrets_only:
            _job_log(job_id, "시크릿·개인정보·설정 패턴 점검 (데이터 흐름 축 생략)")
        jobs = int(os.environ.get("CPGUARD_JOBS", "") or min(os.cpu_count() or 1, 8))

        # 프로젝트에 저장된 제외 설정을 적용한다 — 매 진단 반복하던 손작업을 없앤다.
        from .models import ProjectSetting
        from ..taint.spec import load_rules as _load_rules
        setting = ProjectSetting.objects.filter(project=_project_of(zip_name)).first()
        ex_globs = setting.glob_list if setting else ()
        ex_rules = set(setting.rule_list) if setting else set()
        rules = [r for r in _load_rules() if r.id not in ex_rules]
        if ex_globs or ex_rules:
            _job_log(job_id, f"제외 설정 적용 · 경로 {len(ex_globs)}개 · 규칙 {len(ex_rules)}개")
        # 사용자 규칙 오버레이는 결과를 바꾸므로 산출물에 남긴다 — 재현 못 하는 진단은 안 된다
        from ..taint.spec import user_spec_dir as _usd
        tuned = sorted(p.stem for p in _usd().glob("*.yml")) if _usd().is_dir() else []
        if tuned:
            _job_log(job_id, f"사용자 규칙 오버레이 {len(tuned)}건 적용 · {_usd()}")

        findings, scan_report = scan_path(src_dir, rules=rules, progress=prog,
                                          secrets_only=secrets_only, jobs=jobs,
                                          exclude_globs=ex_globs)
        integrity_note = "" if scan_report.complete else scan_report.summary()

        sca_note, sbom = "", []
        if do_sca:
            _job_set(job_id, status="running", phase="sca", done=0, total=0)
            from .. import sca as _sca
            dep_findings, sca_note, _comps = _sca.scan(src_dir)
            findings += dep_findings
            sbom = _sca.sbom_rows(_comps)
            _job_log(job_id, sca_note)
        _job_log(job_id, f"스캔 계산 완료 · 탐지 {len(findings)}건")

        triage_note = ""
        if do_triage and findings:
            _job_set(job_id, status="running", phase="triage", done=0, total=0, findings=len(findings))
            _job_log(job_id, "LLM 트리아지 실행…")
            from ..triage import TriageUnavailable, available, triage_findings
            from . import config as appcfg
            avail = available()
            eff = (provider or None) or (avail[0] if avail else None)
            try:
                triage_findings(findings, provider=provider or None,
                                model=(model.strip() or appcfg.model_for(eff)))
                _job_log(job_id, "트리아지 완료")
            except TriageUnavailable as e:
                triage_note = f"LLM 트리아지를 건너뛰었습니다 · {e}"
                _job_log(job_id, f"트리아지 건너뜀 · {e}")

        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: (order.get(f.severity, 9), f.rule_id))

        _job_set(job_id, status="running", phase="save", findings=len(findings))
        _job_log(job_id, "결과 집계·저장 중…")
        project = _project_of(zip_name)
        # 이전 진단의 판정을 이어받는다. 재점검(2·3차 진단)에서 지난번에 오탐으로
        # 정리한 것을 처음부터 다시 판정하는 게 현장의 가장 큰 낭비다. 지문(fp)이
        # 같으면 같은 이슈로 보고 감사 상태와 의견을 그대로 가져온다.
        carried_audit, carried_notes = _carry_over_audit(project, findings, base)
        if carried_audit:
            _job_log(job_id, f"이전 진단 판정 승계 {len(carried_audit)}건")
        from collections import Counter as _Counter
        sevc = _Counter(f.severity for f in findings)
        scan = Scan.objects.create(
            name=zip_name, project=project,
            file_count=scan_report.scanned, finding_count=len(findings),
            findings_json=json.dumps(
                [_finding_to_dict(i, f, base) for i, f in enumerate(findings)], ensure_ascii=False),
            sarif_json=json.dumps(to_sarif(findings, base), ensure_ascii=False),
            sources_json=json.dumps(_collect_sources(findings, base), ensure_ascii=False),
            stats_json=json.dumps(_language_stats(scan_report, findings, base), ensure_ascii=False),
            scan_config_json=json.dumps({
                "exclude_globs": list(ex_globs),
                "exclude_rules": sorted(ex_rules),
                "exclude_note": (setting.note if setting else ""),
                # 적용한 규칙 전체 — 검출 0건도 "점검했음"으로 보고서에 남는다
                "applied_rules": [{"id": r.id, "message": r.message, "severity": r.severity,
                                   "cwe": r.cwe} for r in rules],
                "tuned_specs": tuned,
                "sca": bool(do_sca),
                "sca_note": sca_note,
                # 컴포넌트 목록은 취약점이 없어도 산출물이다 — 보고서 부록 E 로 실린다
                "sbom": sbom,
            }, ensure_ascii=False),
            audit_json=json.dumps(carried_audit, ensure_ascii=False),
            audit_notes_json=json.dumps(carried_notes, ensure_ascii=False),
            triage_note=triage_note, integrity_note=integrity_note, standards=standards,
            code_lines=scan_report.code_lines, languages=",".join(scan_report.languages),
            sev_critical=sevc.get("critical", 0), sev_high=sevc.get("high", 0),
            sev_medium=sevc.get("medium", 0), sev_low=sevc.get("low", 0), sev_info=sevc.get("info", 0),
        )
        # 인덱스된 Finding 행 적재(서버측 필터·집계·페이지네이션용, 대량 탐지 대응)
        from .models import FindingRow
        FindingRow.objects.bulk_create([
            FindingRow(scan=scan, idx=d["id"], severity=d["severity"], rule_id=d["rule_id"],
                       cwe=d.get("cwe") or "", owasp=d.get("owasp") or "", file=d["file"], line=d["line"],
                       fp=d.get("fp") or "", category=d.get("category") or "",
                       verdict=d.get("verdict") or "", message=d.get("message") or "")
            for d in scan.findings], batch_size=1000)

        prev = scan.previous()
        if prev is not None:
            diff = scan.compare_with(prev)
            scan.new_count = len(diff["new"])
            scan.resolved_count = len(diff["resolved"])
            scan.save(update_fields=["new_count", "resolved_count"])

        _job_log(job_id, f"저장 완료 · 스캔 #{scan.pk} · 진단 종료")
        _job_set(job_id, status="done", pk=scan.pk, findings=len(findings), ended=time.time())
    except ScanCancelled:
        _job_log(job_id, "사용자 요청으로 중단")
        _job_set(job_id, status="cancelled", ended=time.time())
    except Exception as e:  # 스캔 중 예외 — 진행 페이지에 그대로 보여준다
        _job_log(job_id, f"오류: {type(e).__name__}: {e}")
        _job_set(job_id, status="error", error=f"{type(e).__name__}: {e}", ended=time.time())
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        # 백그라운드 스레드일 때만 커넥션 정리 — 동기(테스트) 실행에선 요청 커넥션을 닫으면 안 된다
        if threading.current_thread() is not threading.main_thread():
            connection.close()


def _shown(text: str) -> str:
    """화면에 내보내는 규칙 메시지. 저장된 문장은 산출물과 영문 사전의 키라 그대로 두고,
    화면 표기만 다른 UI 문구처럼 가운뎃점으로 맞춘다."""
    return text.replace("—", "·")


def _std_names(std, lang: str = "ko") -> dict[str, str]:
    """CWE → 그 기준이 부르는 점검항목명. 검토 화면이 기준을 고르면 이름을 바꿔 부르듯,
    홈과 프로젝트 홈도 같은 이름으로 읽히게 한다. 기준이 없으면 빈 사전(= 규칙 ID 그대로)."""
    if std is None:
        return {}
    en = lang == "en"
    # 한 CWE 가 여러 항목에 걸리면 Standard.item_for 처럼 앞 항목이 이긴다
    return {c: (f"{it.code} " if std.show_code else "") + (it.name_en if en else it.name)
            for it in reversed(std.items) for c in it.cwes}


def _scan_std(scan):
    """그 스캔을 볼 때 쓸 기준 — 진단 때 고른 첫 번째."""
    from .. import standards
    return next((s for s in map(standards.get, scan.standard_ids) if s), None)


def _base_context(lang: str = "ko") -> dict:
    from ..triage import available
    scans = list(Scan.objects.all()[:60])
    # 프로젝트별 최신 스캔만 — 홈 목록은 프로젝트 단위로 보여준다
    latest: dict[str, Scan] = {}
    for s in scans:
        key = s.project or s.name
        if key not in latest:
            latest[key] = s

    # ---- 대시보드 집계 (프로젝트별 최신 스캔 기준) ----
    # 위험도는 비정규화 컬럼에서, 상위 규칙은 FindingRow GROUP BY 에서 — findings_json
    # 역직렬화 없이. 수백 프로젝트에서도 조회가 가볍다.
    sev_keys = ["critical", "high", "medium", "low", "info"]
    agg = {k: 0 for k in sev_keys}
    total = 0
    new_total = 0
    for s in latest.values():
        for k, v in s.sev_counts_fast.items():
            agg[k] = agg.get(k, 0) + v
        total += s.finding_count
        new_total += s.new_count
    from collections import Counter

    from django.db.models import Count, Max
    from .models import FindingRow
    latest_ids = [s.id for s in latest.values()]
    # 프로젝트들이 가장 많이 쓴 기준의 항목명으로 부른다. 여러 규칙이 한 항목에 모이면
    # (java.sqli · js.sqli → SQL 삽입) 합쳐서 센다. 기준이 없으면 규칙 ID 그대로.
    picked = Counter(st.id for st in map(_scan_std, latest.values()) if st)
    from .. import standards as _sm
    top_std = _sm.get(picked.most_common(1)[0][0]) if picked else None
    names = _std_names(top_std, lang)
    rule_agg: dict[str, int] = {}
    for r in (FindingRow.objects.filter(scan_id__in=latest_ids)
              .values("rule_id").annotate(n=Count("id"), c=Max("cwe"))):
        key = names.get((r["c"] or "").upper(), r["rule_id"])
        rule_agg[key] = rule_agg.get(key, 0) + r["n"]
    stats = {
        "total": total,
        "sev": agg,
        "sev_max": max(agg.values()) or 1,
        "crit_high": agg["critical"] + agg["high"],
        "projects": len(latest),
        "scans": len(scans),
        "new_total": new_total,
        "top_rules": sorted(rule_agg.items(), key=lambda x: -x[1])[:8],
        "top_rules_max": max(rule_agg.values()) if rule_agg else 1,
        "std_name": (top_std.name_en if lang == "en" else top_std.name) if top_std else "",
    }
    sev_labels = [("critical", "심각 Critical"), ("high", "높음 High"),
                  ("medium", "중간 Medium"), ("low", "낮음 Low"), ("info", "정보 Info")]
    sev_rows = [{"key": k, "label": lb, "n": agg[k]} for k, lb in sev_labels]
    return {"scans": scans[:30], "projects": list(latest.values()),
            "providers": available(), "stats": stats, "sev_rows": sev_rows,
            "standards": _standard_choices(lang=lang)}


def _standard_choices(selected: list[str] | None = None, lang: str = "ko") -> list[dict]:
    """업로드 폼·산출물 패널의 기준 체크박스. 기본은 행안부 — 국내 진단의 표준 축이다.

    이름·근거는 서버가 만드는 문자열이라 클라이언트 사전이 손대지 못한다. 언어에 맞는
    표기를 여기서 골라 넘긴다."""
    from .. import standards as _sm
    en = lang == "en"
    sel = set(selected) if selected is not None else {_sm.DEFAULT}
    return [{"id": s.id, "name": s.name_en if en else s.name, "source": s.source_for(lang),
             "count": len(s.items), "checked": s.id in sel, "draft": s.draft_note}
            for s in _sm.STANDARDS.values()]


def settings_page(request):
    """LLM API 키 설정 — DATA_DIR/config.json 에 저장하고 환경변수로 적용."""
    from . import config as appcfg
    from ..triage import available
    if request.method == "POST":
        cfg = appcfg.load()
        mdls = dict(cfg.get("models") or {})
        for _cid, env, _label, pname in appcfg.KEYS:
            if request.POST.get(f"clear_{env}"):
                cfg.pop(env, None)
                os.environ.pop(env, None)
            else:
                v = (request.POST.get(env) or "").strip()
                if v and "•" not in v:   # 마스킹된 표시값 그대로면 변경 안 함
                    cfg[env] = v
                    os.environ[env] = v   # 재시작 없이 즉시 적용
            # 모델 오버라이드 (빈 값이면 프로바이더 기본으로 되돌림)
            m = (request.POST.get(f"model_{pname}") or "").strip()
            if m:
                mdls[pname] = m
            else:
                mdls.pop(pname, None)
        for _cid, env, _label in appcfg.EXTRA_ENV:
            if request.POST.get(f"clear_{env}"):
                cfg.pop(env, None)
                os.environ.pop(env, None)
            else:
                v = (request.POST.get(env) or "").strip()
                if v and "•" not in v:
                    cfg[env] = v
                    os.environ[env] = v
        cfg["models"] = mdls
        # 보고서 메타(작성자·기관·발주처·담당자·기간·버전) — PDF 표지/개정이력용
        cfg["report"] = {k: (request.POST.get(f"report_{k}") or "").strip()
                         for k, _l, _p in appcfg.REPORT_FIELDS}
        appcfg.save(cfg)
        return redirect("settings")

    from ..triage.providers import PROVIDERS
    defaults = {name: cls.default_model for name, cls in PROVIDERS.items()}
    cfg = appcfg.load()
    mdls = cfg.get("models") or {}
    rep = cfg.get("report") or {}
    report_fields = [{"key": k, "label": l, "placeholder": p, "value": rep.get(k, "")}
                     for k, l, p in appcfg.REPORT_FIELDS]
    rows = []
    for _cid, env, label, pname in appcfg.KEYS:
        stored = cfg.get(env) or os.environ.get(env, "")
        rows.append({"env": env, "label": label, "pname": pname,
                     "masked": appcfg.mask_key(stored) if stored else "",
                     "set": bool(stored),
                     "model": mdls.get(pname, ""),
                     "model_options": appcfg.MODEL_OPTIONS.get(pname, []),
                     "model_default": defaults.get(pname, "")})
    extras = []
    for _cid, env, label in appcfg.EXTRA_ENV:
        stored = cfg.get(env) or os.environ.get(env, "")
        extras.append({"env": env, "label": label,
                       "value": stored, "set": bool(stored)})
    from .models import ReportTemplate
    return render(request, "settings.html",
                  {"rows": rows, "extras": extras, "providers": available(),
                   "report_fields": report_fields,
                   "templates": ReportTemplate.objects.all(),
                   "standard_choices": _standard_choices(lang=_lang(request))})


def compare(request):
    """스냅샷 비교 — 두 스캔을 골라 신규/해결/유지를 지문 기준으로 대조한다."""
    projects = sorted({p for p in Scan.objects.values_list("project", flat=True) if p})
    proj = request.GET.get("p") or ""
    qs = Scan.objects.filter(project=proj) if proj else Scan.objects.all()
    scans = list(qs[:80])
    a, b = request.GET.get("a"), request.GET.get("b")
    ctx: dict = {"scans": scans, "projects": projects, "proj": proj}
    if a and b:
        try:
            sa = Scan.objects.get(pk=int(a))
            sb = Scan.objects.get(pk=int(b))
        except (Scan.DoesNotExist, ValueError):
            return redirect("compare")
        diff = sb.compare_with(sa)   # sb(대상) 이 sa(기준) 대비
        ctx.update({"a": sa, "b": sb, "new": diff["new"],
                    "resolved": diff["resolved"], "persistent": diff["persistent"]})
    return render(request, "compare.html", ctx)


def reports(request):
    """리포트 — 합본 진단 결과 보고서(다중 프로젝트) + 스캔별 개별 내보내기.

    합본 보고서는 여기서만 만든다. 여러 프로젝트를 한 건의 진단으로 묶는 산출물이라
    스캔 하나를 보고 있는 검토 화면에서는 만들 수 없다."""
    lang = _lang(request)
    scans = list(Scan.objects.all()[:100])
    picked = {int(x) for x in request.GET.getlist("scan") if x.isdigit()}
    latest = {s.project or s.name: s.pk for s in reversed(scans)}   # 프로젝트별 최신
    for s in scans:
        s.checked = (s.pk in picked) if picked else (latest.get(s.project or s.name) == s.pk)
    from .models import ReportTemplate
    return render(request, "reports.html", {
        "scans": scans,
        "report_templates": ReportTemplate.objects.all(),
        "standards": _standard_choices(_stds(request) or None, lang),
    })


@never_cache
def consolidated_report(request):
    """선택한 프로젝트들의 합본 진단 결과 보고서(Word/PDF)."""
    from . import config as appcfg
    ids = [int(x) for x in request.GET.getlist("scan") if x.isdigit()][:100]
    scans = sorted(Scan.objects.filter(pk__in=ids), key=lambda s: -s.pk)
    if not scans:
        return HttpResponse("포함할 프로젝트를 하나 이상 선택하세요.", status=400)

    lang = _lang(request)
    tpl, tobj = _template_for(request)
    stds = [s for s in request.GET.getlist("std") if _standard_id(s)]
    if tobj and tobj.reference_list:
        stds = tobj.reference_list          # 양식이 기준을 고정했으면 그쪽을 따른다
    fmt = "docx" if request.GET.get("fmt", "docx") == "docx" else "pdf"
    meta = appcfg.report_meta()

    tmp = Path(tempfile.mkdtemp(prefix="cpguard_con_")) / f"out.{fmt}"
    try:
        if fmt == "docx":
            from ..report import word as wordmod
            wordmod.consolidated_report(scans, tmp, lang=lang, meta=meta, standards=stds)
            ctype = ("application/vnd.openxmlformats-officedocument"
                     ".wordprocessingml.document")
        else:
            from ..report import pdf as pdfmod
            pdfmod.consolidated_report(scans, tmp, lang=lang, meta=meta, standards=stds,
                                       template=tpl)
            ctype = "application/pdf"
        data = tmp.read_bytes()
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)

    stem = (meta.get("client") or "") + (" " + meta.get("system") if meta.get("system") else "")
    stem = stem.strip() or (scans[0].project or Path(scans[0].name).stem)
    suffix = "consolidated-report" if lang == "en" else "합본_진단결과보고서"
    resp = HttpResponse(data, content_type=ctype)
    resp["Content-Disposition"] = _attachment(_download_name(stem, suffix, fmt))
    return resp


def _standard_id(value: str):
    from .. import standards
    return standards.get(value)


# 무거운 JSON 컬럼 — 포트폴리오 목록엔 필요 없으니 defer 로 로드 안 한다(수백 프로젝트 대응)
_HEAVY_COLS = ("findings_json", "sarif_json", "sources_json", "audit_json", "audit_notes_json")
_SORTS = {
    "recent": "-created_at", "oldest": "created_at",
    "name": "project", "findings": "-finding_count",
    "critical": "-sev_critical", "high": "-sev_high", "new": "-new_count",
}


def _latest_per_project():
    """프로젝트별 최신 스캔만. findings_json 등 무거운 컬럼은 로드하지 않는다."""
    latest: dict[str, Scan] = {}
    for s in Scan.objects.defer(*_HEAVY_COLS).order_by("-created_at").iterator():
        key = s.project or s.name
        if key not in latest:      # order_by -created_at → 첫 등장이 최신
            latest[key] = s
    return latest


def portfolio(request):
    """프로젝트 포트폴리오 — 담당자가 수백 프로젝트를 한눈에. 검색·정렬·필터·다중선택.

    위험도는 비정규화 컬럼에서 읽어 findings_json 역직렬화가 없다(대규모에서 즉답)."""
    rows = list(_latest_per_project().values())

    q = (request.GET.get("q") or "").strip().lower()
    if q:
        rows = [s for s in rows if q in (s.project or s.name).lower()]
    sev = request.GET.get("sev") or ""
    if sev in ("critical", "high", "medium", "low", "info"):
        rows = [s for s in rows if getattr(s, f"sev_{sev}", 0) > 0]

    sort = request.GET.get("sort", "critical")
    key = _SORTS.get(sort, "-sev_critical")
    reverse = key.startswith("-")
    field = key.lstrip("-")
    if field == "project":
        rows.sort(key=lambda s: (s.project or s.name).lower())
    else:
        rows.sort(key=lambda s: getattr(s, field, 0), reverse=reverse)
    # 위험도 정렬 시 2차 키로 high→medium→… 자연스럽게
    if field in ("sev_critical", "sev_high"):
        rows.sort(key=lambda s: (s.sev_critical, s.sev_high, s.sev_medium, s.finding_count), reverse=True)

    total_projects = len(rows)
    # 페이지네이션
    try:
        page = max(1, int(request.GET.get("page", 1)))
    except ValueError:
        page = 1
    size = 50
    pages = max(1, (total_projects + size - 1) // size)
    page = min(page, pages)
    page_rows = rows[(page - 1) * size: page * size]

    # 전체 집계(필터 적용 후) — 헤더 요약
    agg = {k: sum(getattr(s, f"sev_{k}") for s in rows) for k in
           ("critical", "high", "medium", "low", "info")}
    from .models import ReportTemplate
    return render(request, "portfolio.html", {
        "rows": page_rows, "total_projects": total_projects, "agg": agg,
        "q": request.GET.get("q") or "", "sev": sev, "sort": sort,
        "page": page, "pages": pages,
        "page_ids": ",".join(str(s.pk) for s in page_rows),
        "all_ids": ",".join(str(s.pk) for s in rows),
        "report_templates": ReportTemplate.objects.all(),
    })


@never_cache
def portfolio_export(request):
    """선택한 프로젝트들의 산출물(PDF 보고서 + xlsx 분석목록표)을 프로젝트별 폴더로
    묶은 ZIP. 담당자가 배치로 골라 개발자에게 배부하는 용도."""
    import io
    from ..report import excel
    from ..report import pdf as pdfmod
    from ..report import word as wordmod

    from . import config as appcfg
    lang = _lang(request)
    meta = appcfg.report_meta()
    ids = [int(x) for x in (request.GET.get("ids") or "").split(",") if x.strip().isdigit()]
    ids = ids[:300]                                  # 폭주 방지 상한
    kind = request.GET.get("kind", "both")           # report | xlsx | both
    scans = list(Scan.objects.filter(pk__in=ids))
    if not scans:
        return HttpResponse("선택된 프로젝트가 없습니다.", status=400)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for scan in scans:
            proj = (scan.project or Path(scan.name).stem)
            safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in proj)[:80] or f"scan{scan.pk}"
            folder = f"{safe}"
            if kind in ("report", "both"):
                stds = _stds(request, scan)
                tmp = Path(tempfile.mkdtemp(prefix="cpguard_pdf_")) / "r.pdf"
                try:
                    pdfmod.combined_report(scan, tmp, lang=lang, meta=meta, standards=stds)
                    zf.writestr(f"{folder}/{safe}_report.pdf", tmp.read_bytes())
                finally:
                    shutil.rmtree(tmp.parent, ignore_errors=True)
                # Word 본은 담당자가 고쳐 쓰는 원본이라 함께 배부한다
                tmp = Path(tempfile.mkdtemp(prefix="cpguard_docx_")) / "r.docx"
                try:
                    wordmod.combined_report(scan, tmp, lang=lang, meta=meta, standards=stds)
                    zf.writestr(f"{folder}/{safe}_report.docx", tmp.read_bytes())
                finally:
                    shutil.rmtree(tmp.parent, ignore_errors=True)
            if kind in ("xlsx", "both"):
                findings = _findings_from_scan(scan)
                tmp = Path(tempfile.mkdtemp(prefix="cpguard_xlsx_")) / "s.xlsx"
                try:
                    excel.write_workbook(findings, tmp, project=Path(scan.name).stem,
                                         audit=scan.audit, lang=lang,
                                         standards=_stds(request, scan))
                    zf.writestr(f"{folder}/{safe}_analysis-sheet.xlsx", tmp.read_bytes())
                finally:
                    shutil.rmtree(tmp.parent, ignore_errors=True)
    resp = HttpResponse(buf.getvalue(), content_type="application/zip")
    fname = "cpguard-deliverables.zip"
    resp["Content-Disposition"] = _attachment(fname)
    return resp


def _download_name(stem: str, suffix: str, ext: str, budget: int = 180) -> str:
    """다운로드 파일명 — 프로젝트명이 길어도 OS 한계(대개 255바이트)를 넘지 않게 자른다.

    한글은 UTF-8 로 3바이트라 글자 수가 아니라 바이트로 센다. 경로 구분자·따옴표 등
    파일명에 못 쓰는 문자는 함께 정리한다(Content-Disposition 헤더도 깨지지 않게)."""
    import re
    stem = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", stem or "").strip(" .") or "scan"
    tail = f"_{suffix}.{ext}"
    room = max(16, budget - len(tail.encode("utf-8")))
    cut = stem.encode("utf-8")[:room].decode("utf-8", "ignore") or "scan"
    return f"{cut}{tail}"


def _attachment(fname: str) -> str:
    """Content-Disposition 값. 비-ASCII 파일명은 RFC 5987(filename*)로 싣는다.

    헤더 값에 한글이 그대로 들어가면 Django 가 헤더 전체를 RFC 2047 encoded-word
    (=?utf-8?q?...)로 감싸는데, 브라우저는 Content-Disposition 에서 그걸 해석하지
    않아 파일명이 깨진다. 헤더를 ASCII 로 유지하고 원래 이름은 filename* 로 준다."""
    from urllib.parse import quote
    ascii_name = fname.encode("ascii", "ignore").decode("ascii").strip(" _") or "download"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(fname)}"


def _template_for(request):
    """내보내기에 쓸 보고서 양식. ?tpl=<id> 로 고른다(없으면 기본 = 전부 포함)."""
    from .models import ReportTemplate
    tid = request.GET.get("tpl")
    if not tid or not tid.isdigit():
        return None, None
    t = ReportTemplate.objects.filter(pk=int(tid)).first()
    return (t.as_dict() if t else None), t


def _pdf_response(scan, kind: str, lang: str = "ko", standards: list[str] | None = None,
                  template: dict | None = None):
    from ..report import pdf as pdfmod
    from . import config as appcfg
    meta = appcfg.report_meta()          # 설정의 보고서 정보(작성자·기관·발주처·기간·버전)
    tmp = Path(tempfile.mkdtemp(prefix="cpguard_pdf_")) / "out.pdf"
    try:
        if kind == "guide":
            pdfmod.remediation_guide(scan, tmp, lang=lang, meta=meta)
            suffix = "remediation-guide" if lang == "en" else "조치가이드"
        else:
            pdfmod.combined_report(scan, tmp, lang=lang, meta=meta, standards=standards,
                                   template=template)
            suffix = "assessment-report" if lang == "en" else "진단결과보고서"
        data = tmp.read_bytes()
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)
    resp = HttpResponse(data, content_type="application/pdf")
    resp["Content-Disposition"] = _attachment(_download_name(Path(scan.name).stem, suffix, "pdf"))
    return resp


@never_cache
def export_pdf_report(request, pk: int):
    """합본 진단 결과 보고서(PDF)."""
    scan = get_object_or_404(Scan, pk=pk)
    tpl, tobj = _template_for(request)
    stds = (tobj.reference_list if tobj and tobj.reference_list else _stds(request, scan))
    return _pdf_response(scan, "combined", _lang(request), stds, template=tpl)


@never_cache
def export_docx_report(request, pk: int):
    """합본 진단 결과 보고서(Word) — 담당자가 발주처 양식에 맞춰 고쳐 쓰는 원본."""
    from ..report import word as wordmod
    from . import config as appcfg
    scan = get_object_or_404(Scan, pk=pk)
    lang = _lang(request)
    tmp = Path(tempfile.mkdtemp(prefix="cpguard_docx_")) / "out.docx"
    try:
        wordmod.combined_report(scan, tmp, lang=lang, meta=appcfg.report_meta(),
                                standards=_stds(request, scan))
        data = tmp.read_bytes()
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)
    suffix = "assessment-report" if lang == "en" else "진단결과보고서"
    resp = HttpResponse(
        data,
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    resp["Content-Disposition"] = _attachment(_download_name(Path(scan.name).stem, suffix, "docx"))
    return resp


@never_cache
def export_pdf_guide(request, pk: int):
    """유형별 조치 가이드(PDF)."""
    return _pdf_response(get_object_or_404(Scan, pk=pk), "guide", _lang(request))


# ---- 대량 탐지: 서버측 집계·페이지네이션 API (Finding 테이블 질의) ----

def scan_summary_api(request, pk: int):
    """스캔 집계(위험도·상위 규칙·상위 파일) — DB 집계라 5만 건도 즉답."""
    from django.db.models import Count, Max
    from .models import FindingRow
    get_object_or_404(Scan, pk=pk)
    qs = FindingRow.objects.filter(scan_id=pk)
    sev = {r["severity"]: r["n"] for r in qs.values("severity").annotate(n=Count("id"))}
    rules = qs.values("rule_id").annotate(n=Count("id"), c=Max("cwe")).order_by("-n")[:15]
    files = qs.values("file").annotate(n=Count("id")).order_by("-n")[:15]
    cats = qs.exclude(category="").values("category").annotate(n=Count("id")).order_by("-n")
    cwes = qs.exclude(cwe="").values("cwe").annotate(n=Count("id")).order_by("-n")[:12]
    verdicts = qs.exclude(verdict="").values("verdict").annotate(n=Count("id")).order_by("-n")
    return JsonResponse({
        "total": qs.count(), "severity": sev,
        # 세 번째 값은 그 규칙의 CWE — 화면이 점검 기준의 항목명을 붙이는 데 쓴다
        "top_rules": [[r["rule_id"], r["n"], r["c"] or ""] for r in rules],
        "top_files": [[r["file"], r["n"]] for r in files],
        "by_category": [[r["category"], r["n"]] for r in cats],
        "top_cwe": [[r["cwe"], r["n"]] for r in cwes],
        "by_verdict": [[r["verdict"], r["n"]] for r in verdicts],
    })


def _standard(request):
    """필터용 단일 기준. 산출물 링크는 `?std=a,b` 형태를 쓰므로 목록이 와도 첫 값을 받는다."""
    from .. import standards
    raw = request.GET.get("std") or ""
    return next((s for s in (standards.get(x) for x in raw.split(",")) if s), None)


def scan_standard_api(request, pk: int):
    """선택한 기준의 점검항목별 결과. 항목 하나도 숨기지 않고 '양호'까지 함께 준다 —
    점검했는데 안 걸린 항목이 보여야 산출물이 점검표 구실을 한다."""
    from django.db.models import Count

    from .. import standards
    from .models import FindingRow
    get_object_or_404(Scan, pk=pk)
    std = _standard(request)
    if std is None:
        lang = _lang(request)
        return JsonResponse({"standards": [
            {"id": s.id, "name": s.name_en if lang == "en" else s.name, "name_en": s.name_en,
             "source": s.source_for(lang), "count": len(s.items)}
            for s in standards.STANDARDS.values()]})
    counts = {r["cwe"]: r["n"] for r in FindingRow.objects.filter(scan_id=pk)
              .exclude(cwe="").values("cwe").annotate(n=Count("id"))}
    items = standards.coverage(std, counts)
    # 항목명·유형은 서버가 만드는 문자열이라 클라이언트 사전이 손대지 못한다 — 여기서 고른다.
    if _lang(request) == "en":
        for it in items:
            it["name"], it["group"] = it["name_en"], it["group_en"]
    return JsonResponse({
        "id": std.id, "name": std.name_en if _lang(request) == "en" else std.name,
        "name_en": std.name_en, "source": std.source_for(_lang(request)),
        "show_code": std.show_code,
        "items": items,
        "violated": sum(1 for i in items if i["n"]),
        "not_covered": sum(1 for i in items if not i["covered"]),
        "total_items": len(items),
        "unmapped": standards.unmapped(std, counts),
    })


def scan_findings_api(request, pk: int):
    """필터·정렬·페이지네이션된 finding 목록(JSON). 분석 화면 가상 스크롤용."""
    from django.db.models import Case, IntegerField, Q, When
    from .models import FindingRow
    scan = get_object_or_404(Scan, pk=pk)
    audit = scan.audit                       # idx(str) -> 상태. 대량 모드 행 색·감사 상태 필터용
    qs = FindingRow.objects.filter(scan_id=pk)

    if sev := request.GET.get("severity"):
        qs = qs.filter(severity=sev)
    # 감사 상태 필터: none=미확인(상태 없음), 그 외=해당 상태만
    if a := request.GET.get("audit"):
        audited = [int(k) for k in audit]
        if a == "none":
            qs = qs.exclude(idx__in=audited)
        else:
            qs = qs.filter(idx__in=[int(k) for k, v in audit.items() if v == a])
    if rule := request.GET.get("rule"):
        qs = qs.filter(rule_id=rule)
    # 점검 기준 필터: std=기준, item=그 기준의 점검항목 코드
    if std := _standard(request):
        item_code = request.GET.get("item")
        if item_code:
            it = next((i for i in std.items if i.code == item_code), None)
            qs = qs.filter(cwe__in=list(it.cwes)) if it else qs.none()
        elif request.GET.get("only_std") == "1":
            qs = qs.filter(cwe__in=sorted(std.cwes))
    if f := request.GET.get("file"):
        qs = qs.filter(file=f)
    if q := (request.GET.get("q") or "").strip():
        qs = qs.filter(Q(rule_id__icontains=q) | Q(file__icontains=q)
                       | Q(message__icontains=q) | Q(cwe__icontains=q))

    sev_rank = Case(When(severity="critical", then=0), When(severity="high", then=1),
                    When(severity="medium", then=2), When(severity="low", then=3),
                    default=4, output_field=IntegerField())
    qs = qs.annotate(_sr=sev_rank).order_by("_sr", "rule_id", "file", "line")

    total = qs.count()
    try:
        page = max(1, int(request.GET.get("page", 1)))
        size = min(max(1, int(request.GET.get("size", 100))), 500)
    except ValueError:
        page, size = 1, 100
    rows = list(qs[(page - 1) * size: page * size].values(
        "idx", "severity", "rule_id", "cwe", "owasp", "file", "line", "fp", "category", "verdict"))
    for r in rows:                            # 행 배경색·라벨용 감사 상태
        r["audit"] = audit.get(str(r["idx"]), "")
    return JsonResponse({"total": total, "page": page, "size": size, "rows": rows})


def audit_history_api(request, pk: int, idx: int):
    """이슈 하나의 판정 이력 — 인스펙터 하단이 읽는다."""
    from .models import AuditEvent
    get_object_or_404(Scan, pk=pk)
    rows = [{"before": e.before, "after": e.after, "bulk": e.bulk,
             "at": e.at.strftime("%Y-%m-%d %H:%M"), "actor": e.actor}
            for e in AuditEvent.objects.filter(scan_id=pk, idx=idx)[:50]]
    return JsonResponse({"events": rows})


def scan_finding_api(request, pk: int, idx: int):
    """단일 finding 의 전체 상세(흐름 steps) + 그 이슈가 touch 하는 원본만 — 대량 모드에서
    선택 시 지연 로드용."""
    scan = get_object_or_404(Scan, pk=pk)
    findings = scan.findings
    if not (0 <= idx < len(findings)):
        return JsonResponse({"error": "없는 이슈"}, status=404)
    f = findings[idx]
    f["audit"] = scan.audit.get(str(idx), "")
    f["audit_note"] = scan.audit_notes.get(str(idx), "")
    f["message"] = _shown(tr(f.get("message", ""), _lang(request)))
    prev = scan.previous()
    new_fps = scan.compare_with(prev)["new_fps"] if prev else set()
    f["is_new"] = bool(prev) and f.get("fp") in new_fps
    src = scan.sources
    want = {s["file"] for s in f.get("steps", [])}
    subset = {k: v for k, v in src.items()
              if k in want or any(k.endswith("/" + fn) or fn.endswith("/" + k) for fn in want)}
    return JsonResponse({"finding": f, "sources": subset})


# 확장자 -> 언어. 탐지는 파일 경로만 들고 있어서 언어별 이슈 수는 여기서 되짚는다.
def _language_stats(report, findings, base: Path) -> dict:
    """언어별 파일 수·라인 수·이슈 수·밀도(이슈/KLOC).

    발주처 보고서 첫 장이 늘 '분석 대상 현황'이다. 지금까지는 진단원이 따로 셌다.
    밀도는 어디부터 볼지 정하는 데도 쓴다.
    """
    from ..parse import loader
    by = {k: dict(v) for k, v in (report.by_language or {}).items()}
    for f in findings:
        try:
            lang = loader.language_name_for(Path(f.sink.loc.file))
        except Exception:
            lang = None
        if not lang:
            continue
        e = by.setdefault(lang, {"files": 0, "lines": 0})
        e["issues"] = e.get("issues", 0) + 1
    for e in by.values():
        e.setdefault("issues", 0)
        e["density"] = round(e["issues"] / (e["lines"] / 1000), 2) if e["lines"] else 0.0
    return {"by_language": by}


def _carry_over_audit(project: str, findings: list, base: Path) -> tuple[dict, dict]:
    """같은 프로젝트의 직전 스캔에서 감사 상태·의견을 지문 기준으로 가져온다.

    반환은 (audit, audit_notes) — 새 스캔의 인덱스를 키로 하는 dict.
    직전 스캔이 없으면 빈 dict. 지문이 같은 이슈가 여러 건이면 첫 건만 잇는다.
    """
    prev = (Scan.objects.filter(project=project).order_by("-created_at").first()
            if project else None)
    if prev is None:
        return {}, {}
    old_audit, old_notes = prev.audit, prev.audit_notes
    if not old_audit and not old_notes:
        return {}, {}
    by_fp: dict[str, str] = {}
    notes_by_fp: dict[str, str] = {}
    from cpguard.report.finding import stored_fp
    for f in prev.findings:
        fp = stored_fp(f)          # 그 사이 규칙이 개명됐으면 현재 이름으로 다시 계산된다
        if not fp:
            continue
        key = str(f["id"])
        if key in old_audit and fp not in by_fp:
            by_fp[fp] = old_audit[key]
        if key in old_notes and fp not in notes_by_fp:
            notes_by_fp[fp] = old_notes[key]

    audit, notes = {}, {}
    for i, f in enumerate(findings):
        fp = _fingerprint(f, _rel(f.sink.loc.file, base))
        if fp in by_fp:
            audit[str(i)] = by_fp[fp]
        if fp in notes_by_fp:
            notes[str(i)] = notes_by_fp[fp]
    return audit, notes


def _fingerprint(f: Finding, rel_file: str) -> str:
    from cpguard.report.finding import fingerprint
    return fingerprint(f.rule_id, rel_file, f.sink.code)


def _project_of(filename: str) -> str:
    """업로드 파일명 → 프로젝트 이름. 'app-main.zip' / 'app-v2.zip' 은 같은 프로젝트로 본다."""
    import re
    stem = Path(filename).stem
    stem = re.sub(r"[-_ ](?:main|master|dev|develop|v?\d+(?:\.\d+)*|\d{8}|\d{6})$", "", stem, flags=re.I)
    return stem.strip() or Path(filename).stem


def _rel(path: str, base: Path) -> str:
    # Windows 긴 경로 탐색용 \\?\ 접두는 저장·표시 경로에 남기지 않는다.
    path = strip_longpath(path)
    base = Path(strip_longpath(base))
    try:
        return str(Path(path).resolve().relative_to(base)).replace("\\", "/")
    except Exception:
        return Path(path).name


def _finding_to_dict(idx: int, f: Finding, base: Path) -> dict:
    return {
        "id": idx,
        "rule_id": f.rule_id,
        "message": f.message,
        "severity": f.severity,
        "cwe": f.cwe,
        "owasp": f.owasp,
        "file": _rel(f.sink.loc.file, base),
        "line": f.sink.loc.start_line,
        "verdict": f.verdict,
        "confidence": f.confidence,
        "triage_reason": f.triage_reason,
        "triage_provider": f.triage_provider,
        "precision": f.precision,
        "fp_hint": f.fp_hint,
        "uncertain": f.uncertain,
        "matched_value": f.matched_value,
        "category": f.category,
        "fp": _fingerprint(f, _rel(f.sink.loc.file, base)),
        "steps": [
            {"kind": s.kind, "file": _rel(s.loc.file, base),
             "line": s.loc.start_line, "code": s.code}
            for s in f.steps
        ],
    }


def _collect_sources(findings: list[Finding], base: Path) -> dict[str, str]:
    """탐지가 있는 파일의 원본만 모은다 — 코드 뷰어가 흐름을 원문 위에 표시하도록."""
    wanted: set[str] = set()
    for f in findings:
        for s in f.steps:
            wanted.add(s.loc.file)

    out: dict[str, str] = {}
    total = 0
    for abs_path in sorted(wanted):
        p = Path(abs_path)
        try:
            if not p.is_file() or p.stat().st_size > MAX_SOURCE_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        total += len(text)
        if total > MAX_SOURCES_TOTAL:
            break
        out[_rel(abs_path, base)] = text
    return out


def index(request):
    ctx = _base_context(_lang(request))
    ctx["secrets_mode"] = request.GET.get("mode") == "secrets"
    return render(request, "index.html", ctx)


def _render_markdown(md: str) -> str:
    """가이드용 최소 마크다운 → HTML. 외부 의존성 없이(오프라인) 필요한 문법만 지원:
    제목·목록(순서/비순서)·표·코드블록·인라인코드·굵게·링크·인용·구분선."""
    import html
    import re

    out: list[str] = []
    list_tag = None          # 'ul' | 'ol' | None
    in_code = False
    code_buf: list[str] = []
    table_buf: list[list[str]] = []

    def close_list():
        nonlocal list_tag
        if list_tag:
            out.append(f"</{list_tag}>")
            list_tag = None

    def close_table():
        """모아 둔 표 줄을 <table> 로 낸다. 첫 줄이 머리, 구분줄은 버린다."""
        nonlocal table_buf
        if not table_buf:
            return
        rows = [r for r in table_buf if not all(set(c) <= set("-: ") for c in r)]
        table_buf = []
        if not rows:
            return
        head, body = rows[0], rows[1:]
        cells = "".join(f"<th>{inline(c)}</th>" for c in head)
        html_rows = [f"<tr>{cells}</tr>"]
        for r in body:
            html_rows.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>")
        out.append("<table>" + "".join(html_rows) + "</table>")

    def split_row(ln: str) -> list[str]:
        return [c.strip() for c in ln.strip().strip("|").split("|")]

    def inline(s: str) -> str:
        s = html.escape(s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
        s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)",
                   r'<a href="\2" target="_blank" rel="noopener">\1</a>', s)
        return s

    for ln in md.split("\n"):
        if ln.strip().startswith("```"):
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code_buf)) + "</code></pre>")
                code_buf, in_code = [], False
            else:
                close_list(); in_code = True
            continue
        if in_code:
            code_buf.append(ln); continue
        if ln.lstrip().startswith("|") and ln.rstrip().endswith("|"):
            close_list(); table_buf.append(split_row(ln)); continue
        close_table()
        if not ln.strip():
            close_list(); continue
        m = re.match(r"(#{1,4})\s+(.*)", ln)
        if m:
            close_list()
            lvl = len(m.group(1))
            out.append(f"<h{lvl}>{inline(m.group(2))}</h{lvl}>"); continue
        if ln.strip() == "---":
            close_list(); out.append("<hr>"); continue
        if ln.startswith("> "):
            close_list(); out.append(f"<blockquote>{inline(ln[2:])}</blockquote>"); continue
        m = re.match(r"\s*\d+\.\s+(.*)", ln)
        if m:
            if list_tag != "ol":
                close_list(); out.append("<ol>"); list_tag = "ol"
            out.append(f"<li>{inline(m.group(1))}</li>"); continue
        m = re.match(r"\s*[-*]\s+(.*)", ln)
        if m:
            if list_tag != "ul":
                close_list(); out.append("<ul>"); list_tag = "ul"
            out.append(f"<li>{inline(m.group(1))}</li>"); continue
        # 목록 항목의 이어지는 줄(들여쓴 채 계속 쓴 문장). 새 문단으로 끊으면 목록이
        # 닫혀 번호가 1 로 되돌아간다 — 앞 항목에 이어 붙인다.
        if list_tag and ln.startswith(("  ", "	")) and out and out[-1].endswith("</li>"):
            out[-1] = out[-1][:-len("</li>")] + " " + inline(ln.strip()) + "</li>"
            continue
        close_list()
        out.append(f"<p>{inline(ln)}</p>")
    close_list()
    close_table()
    if in_code and code_buf:
        out.append("<pre><code>" + html.escape("\n".join(code_buf)) + "</code></pre>")
    return "\n".join(out)


def guide(request):
    """사용 가이드 — 번들된 guide.md 를 렌더링."""
    from django.utils.safestring import mark_safe
    from pathlib import Path as _P
    md = (_P(__file__).parent / "guide.md").read_text(encoding="utf-8")
    return render(request, "guide.html", {"content": mark_safe(_render_markdown(md))})


def upload(request):
    """zip 을 하나 이상 받아 각 프로젝트를 workdir 에 저장하고 스캔을 큐에 넣는다.

    - 파일 여러 개(multi-select): 각 zip 이 프로젝트 하나.
    - zip 안에 프로젝트 zip 여러 개(배치 zip): 펼쳐서 각각 프로젝트.
    여러 프로젝트면 배치 진행 페이지로, 하나면 기존 단일 진행 페이지로 보낸다."""
    if request.method != "POST":
        return redirect("index")

    ups = request.FILES.getlist("archive")
    if not ups:
        return render(request, "index.html",
                      {**_base_context(_lang(request)), "error": "zip 파일을 선택하세요."})

    _job_prune()
    # (표시 이름, workdir) 목록으로 프로젝트를 모은다. 배치 zip 은 내부 zip 으로 펼친다.
    projects: list[tuple[str, Path]] = []
    skipped: list[str] = []
    for up in ups:
        if not up.name.lower().endswith(".zip"):
            skipped.append(up.name)
            continue
        wd = Path(tempfile.mkdtemp(prefix="cpguard_"))
        with open(wd / "upload.zip", "wb") as fh:
            for chunk in up.chunks():
                fh.write(chunk)
        inner = _split_batch_zip(wd / "upload.zip")
        if inner:
            projects.extend(inner)
            shutil.rmtree(wd, ignore_errors=True)   # 배치 컨테이너 자체는 스캔 안 함
        else:
            projects.append((up.name, wd))

    if not projects:
        msg = "zip 파일만 지원합니다." + (f" (건너뜀: {', '.join(skipped)})" if skipped else "")
        return render(request, "index.html", {**_base_context(_lang(request)), "error": msg})

    do_triage = bool(request.POST.get("triage"))
    provider = request.POST.get("provider", "")
    secrets_only = bool(request.POST.get("secrets_only"))
    do_sca = bool(request.POST.get("sca"))
    model = request.POST.get("model", "")
    # 진단 전에 고른 점검 기준. 기준은 결과 산출 방식만 바꾸므로 스캔 자체는 동일하다.
    from .. import standards as _std
    chosen = ",".join(s for s in request.POST.getlist("standards") if _std.get(s))

    # 잡 생성
    jobs = []   # (job_id, args)
    for name, wd in projects:
        job_id = uuid.uuid4().hex
        args = (job_id, wd, name, do_triage, provider, secrets_only, model, chosen, do_sca)
        jobs.append((job_id, args))

    async_ = _async_scan()

    # 단일 프로젝트 — 기존 단일 진행 흐름 유지(하위호환)
    if len(jobs) == 1:
        job_id, args = jobs[0]
        _job_set(job_id, status="running", phase="준비", done=0, total=0, findings=0,
                 name=args[2], started=time.time())
        if async_:
            _enqueue_scan(args)
            return redirect("scan_progress", job_id=job_id)
        _run_scan_job(*args)
        job = _job_get(job_id)
        if job.get("status") == "error":
            return render(request, "index.html", {**_base_context(_lang(request)), "error": job.get("error", "스캔 실패")})
        return redirect("detail", pk=job["pk"])

    # 다건 — 배치로 묶어 순차 처리
    batch_id = uuid.uuid4().hex
    job_ids = []
    for job_id, args in jobs:
        _job_set(job_id, status="queued", phase="대기", done=0, total=0, findings=0,
                 name=args[2], batch_id=batch_id)
        job_ids.append(job_id)
    _batch_set(batch_id, job_ids=job_ids, total=len(job_ids),
               started=time.time(), skipped=skipped)

    if async_:
        for _job_id, args in jobs:
            _enqueue_scan(args)
        return redirect("batch_progress", batch_id=batch_id)

    # 동기(테스트) — 순서대로 실행
    for _job_id, args in jobs:
        _run_scan_job(*args)
    return redirect("batch_progress", batch_id=batch_id)


def scan_progress(request, job_id: str):
    """스캔 진행 화면 — 상태를 폴링해 진행바를 갱신하고, 끝나면 분석 화면로 이동한다."""
    job = _job_get(job_id)
    if not job:
        return redirect("index")
    return render(request, "progress.html", {"job_id": job_id, "name": job.get("name", "")})


def scan_status(request, job_id: str):
    """진행 상태 JSON (진행 페이지가 폴링)."""
    job = _job_get(job_id)
    if not job:
        return JsonResponse({"status": "unknown"}, status=404)
    started = job.get("started")
    return JsonResponse({
        "status": job.get("status", "running"),
        "cancel": bool(job.get("cancel")),
        "phase": job.get("phase", ""),
        "steps": job.get("steps", []),
        "done": job.get("done", 0),
        "total": job.get("total", 0),
        "findings": job.get("findings", 0),
        "pk": job.get("pk"),
        "error": job.get("error"),
        "elapsed": int(time.time() - started) if started else 0,
        "log": job.get("log", []),
    })


def batch_progress(request, batch_id: str):
    """배치 진행 화면 — 프로젝트별 상태 행 + 전체 진행. 다건 업로드용."""
    b = _batch_get(batch_id)
    if not b:
        return redirect("index")
    return render(request, "batch.html", {"batch_id": batch_id, "total": b.get("total", 0)})


def batch_status(request, batch_id: str):
    """배치 상태 JSON (배치 진행 페이지가 폴링)."""
    b = _batch_get(batch_id)
    if not b:
        return JsonResponse({"status": "unknown"}, status=404)
    jobs = []
    done = errored = 0
    for jid in b.get("job_ids", []):
        j = _job_get(jid)
        st = j.get("status", "queued")
        if st == "done":
            done += 1
        elif st in ("error", "cancelled"):
            errored += 1
        jobs.append({
            "name": j.get("name", ""), "status": st, "phase": j.get("phase", ""),
            "findings": j.get("findings", 0), "pk": j.get("pk"), "error": j.get("error"),
        })
    total = b.get("total", len(jobs))
    finished = done + errored
    return JsonResponse({
        "total": total, "done": done, "errored": errored, "finished": finished,
        "complete": finished >= total, "jobs": jobs,
        "started": b.get("started"),
        "elapsed": int(time.time() - b["started"]) if b.get("started") else 0,
    })


@require_POST
def cancel_scan(request, job_id: str):
    """진행 중인 스캔 중단 — 다음 진행 콜백에서 멈춘다."""
    if not _job_get(job_id):
        return JsonResponse({"ok": False, "error": "없는 작업"}, status=404)
    _job_set(job_id, cancel=True)
    _job_log(job_id, "중단 요청 접수 · 진행 중인 단계가 끝나는 대로 멈춥니다")
    return JsonResponse({"ok": True})


@require_POST
def cancel_batch(request, batch_id: str):
    """배치 전체 중단 — 진행 중인 항목은 멈추고 대기 항목은 시작하지 않는다."""
    b = _batch_get(batch_id)
    if not b:
        return JsonResponse({"ok": False, "error": "없는 배치"}, status=404)
    _batch_set(batch_id, cancel=True)
    for jid in b.get("job_ids", []):
        _job_set(jid, cancel=True)
    return JsonResponse({"ok": True})


@require_POST
def delete_many(request):
    """선택한 스캔 일괄 삭제 — 배치를 잘못 돌리면 수백 건이 쌓인다."""
    pks = [int(x) for x in request.POST.getlist("pk") if x.isdigit()]
    n = Scan.objects.filter(pk__in=pks).delete()[0] if pks else 0
    return redirect(request.POST.get("next") or "index")


def running_scans(request):
    """지금 돌고 있는 진단 — 어느 화면에서든 되돌아갈 수 있게 배너가 이걸 읽는다."""
    from django.urls import reverse
    with _JOBS_LOCK:
        jobs = {j: dict(v) for j, v in _JOBS.items()}
        batches = {b: dict(v) for b, v in _BATCHES.items()}
    out = []
    for bid, b in batches.items():
        if b.get("cancel"):
            continue
        ids = b.get("job_ids", [])
        fin = sum(1 for j in ids if jobs.get(j, {}).get("status") in ("done", "error", "cancelled"))
        if ids and fin < len(ids):
            out.append({"kind": "batch", "name": f"배치 진단 {fin}/{len(ids)}",
                        "url": reverse("batch_progress", args=[bid])})
    for jid, j in jobs.items():
        if j.get("status") in ("running", "queued") and not j.get("cancel") and not j.get("batch_id"):
            out.append({"kind": "scan", "name": j.get("name", "진단"),
                        "url": reverse("scan_progress", args=[jid])})
    return JsonResponse({"running": out})


def detail(request, pk: int):
    """취약점 검토 — 좌: 이슈 트리, 중앙: 코드 뷰어, 우: 상세/흐름."""
    scan = get_object_or_404(Scan, pk=pk)
    lang = _lang(request)
    findings = scan.findings
    audit = scan.audit
    notes = scan.audit_notes
    for i, f in enumerate(findings):
        f.setdefault("id", i)   # 구버전/외부 생성 스캔은 id 가 없을 수 있다
        f["audit"] = audit.get(str(f["id"]), "")
        f["audit_note"] = notes.get(str(f["id"]), "")
        f["message"] = _shown(tr(f.get("message", ""), lang))

    # 이전 스캔 대비 신규 여부를 각 이슈에 표시 (조사 우선순위의 첫 번째 신호)
    prev = scan.previous()
    new_fps = scan.compare_with(prev)["new_fps"] if prev else set()
    for f in findings:
        f["is_new"] = bool(prev) and f.get("fp") in new_fps

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (sev_order.get(f["severity"], 9), f["file"], f["line"]))

    # 대량 탐지 가드: 5만 건을 통째로 브라우저에 임베드하면 멈춘다. 위험도 상위 N 만
    # 임베드하고 나머지는 집계 API(/api/summary, /api/findings)로 조회하도록 안내한다.
    total = len(findings)
    LARGE = 3000
    # ?large=1 로 소량 스캔에서도 대량 모드(서버측 목록)를 강제할 수 있다(데모·검증용).
    truncated = total if (total > LARGE or request.GET.get("large")) else 0
    if total > LARGE:
        findings = findings[:LARGE]

    # 대량 모드에서는 원본을 페이지에 임베드하지 않는다(64MB 를 통째로 넣으면 브라우저가 멈춘다).
    # 이슈를 고르면 scan_finding_api 가 그 이슈의 원본만 지연 로드한다.
    sources = {} if truncated else scan.sources

    return render(request, "workbench.html", {
        "scan": scan,
        "prev": prev,
        # 소스 원문에는 </script> 같은 문자열이 들어있을 수 있다.
        # 템플릿에서 json_script 필터로 내보내 스크립트 태그 탈출을 막는다.
        "findings": findings,
        "sources": sources,
        # 위험도 배지는 조치대상 기준 — 오탐·보류·조치완료로 판정하면 줄어든다.
        # 탐지 총계(total)는 스캔이 찾은 사실이라 그대로 둔다.
        "counts": scan.open_severity_counts,
        # 재점검이면 지난 판정을 몇 건 이어받았는지 — 이걸 보여줘야 사람이 믿고 넘어간다
        "carried": len(scan.audit) if prev else 0,
        "rule_counts": scan.rule_counts,
        "file_counts": scan.file_counts[:40],
        "total": total,
        # 판정을 마친 건수 — 검토 화면의 진행 막대
        "audited": sum(1 for v in audit.values() if v),
        "shown": len(findings),
        "truncated": truncated,
        # 진단 시 고른 기준 — 검토 화면의 기준 셀렉트를 여기에 맞춘다
        "scan_standards": _standard_choices(scan.standard_ids, _lang(request)),
    })


@require_POST
def report_templates(request):
    """보고서 양식 저장·삭제. 발주처별 양식이 사업마다 쌓이므로 이름 붙여 재사용한다."""
    from .models import ReportTemplate
    if request.POST.get("delete"):
        ReportTemplate.objects.filter(pk=request.POST.get("delete")).delete()
        return redirect("settings")
    name = (request.POST.get("name") or "").strip()
    if not name:
        return redirect("settings")
    flags = {k: bool(request.POST.get(k)) for k in
             ("include_detail", "include_source", "include_comment",
              "include_exclusions", "include_rule_list", "include_scope")}
    ReportTemplate.objects.update_or_create(
        name=name,
        defaults={"title_override": (request.POST.get("title_override") or "").strip(),
                  "header_note": (request.POST.get("header_note") or "").strip(),
                  "logo_path": (request.POST.get("logo_path") or "").strip(),
                  "references": (request.POST.get("references") or "").strip(), **flags})
    return redirect("settings")


@require_POST
def project_settings(request, name: str):
    """프로젝트 제외 설정 저장 — 다음 진단부터 적용된다."""
    from .models import ProjectSetting
    st, _ = ProjectSetting.objects.get_or_create(project=name)
    st.exclude_globs = (request.POST.get("exclude_globs") or "").strip()
    st.exclude_rules = (request.POST.get("exclude_rules") or "").strip()
    st.note = (request.POST.get("note") or "").strip()[:2000]
    st.save()
    return redirect("project_home", name=name)


def project_home(request, name: str):
    """프로젝트 홈 — '지금 안전한가 / 뭐가 새로 생겼나 / 뭘 먼저 봐야 하나' 에 즉시 답한다.

    대시보드가 아니라 조사 시작점이다: 우선 조사 대상을 한 번의 클릭으로 열 수 있어야 한다.
    """
    from .models import ProjectSetting
    scans = list(Scan.objects.filter(project=name).order_by("-created_at"))
    if not scans:
        return redirect("index")
    latest = scans[0]
    prev = scans[1] if len(scans) > 1 else None
    diff = latest.compare_with(prev) if prev else {"new": [], "resolved": [], "new_fps": set()}
    audit = latest.audit
    new_fps = diff["new_fps"]

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    # 우선 조사: 감사 안 된 것 중 신규 → 위험도 순
    priority = [f for f in latest.findings if not audit.get(str(f["id"]))]
    priority.sort(key=lambda f: (0 if f.get("fp") in new_fps else 1,
                                 sev_order.get(f["severity"], 9), f["file"]))
    std = _scan_std(latest)
    std_names = _std_names(std, _lang(request))
    for f in priority[:8]:
        # SCA 탐지는 규칙 id 가 전부 같다. 구분되는 것은 컴포넌트와 CVE 다.
        f["name"] = (f["matched_value"] if f.get("category") == "dependency" and f.get("matched_value")
                     else std_names.get((f.get("cwe") or "").upper(), f["rule_id"]))

    # 추세: 오래된 것 → 최신 (최대 12회)
    trend = [{"pk": s.pk, "when": s.created_at, "total": s.finding_count,
              "counts": s.severity_counts, "new": s.new_count, "resolved": s.resolved_count}
             for s in reversed(scans[:12])]
    risk_delta = (latest.finding_count - prev.finding_count) if prev else 0

    return render(request, "project_home.html", {
        "project": name,
        "latest": latest,
        "prev": prev,
        "counts": latest.open_severity_counts,
        "audit_summary": latest.audit_summary,
        "priority": priority[:8],
        "std_names": std_names,
        "std_name": (std.name_en if _lang(request) == "en" else std.name) if std else "",
        "new_count": len(diff["new"]),
        "resolved_count": len(diff["resolved"]),
        "new_fps": new_fps,
        "risk_delta": risk_delta,
        "trend": trend,
        "trend_max": max((t["total"] for t in trend), default=1) or 1,
        "scans": scans,
        "audited": sum(1 for f in latest.findings if audit.get(str(f["id"]))),
        "setting": ProjectSetting.objects.filter(project=name).first(),
        "applied_excludes": latest.scan_config.get("exclude_globs") or [],
        # 이번 진단이 어떤 조건으로 돌았는지 — 규칙 오버레이와 SCA 수행 여부.
        # 산출물에만 있고 화면에 없으면 진단원이 결과 차이의 이유를 못 찾는다.
        "tuned_specs": latest.scan_config.get("tuned_specs") or [],
        "sca_done": bool(latest.scan_config.get("sca")),
        "sca_note": latest.scan_config.get("sca_note") or "",
    })


@require_POST
def set_audit(request, pk: int):
    """사람이 확정한 감사 결과 저장 (Fortify 의 analysis 필드에 해당)."""
    scan = get_object_or_404(Scan, pk=pk)
    try:
        idx = int(request.POST.get("index", ""))
    except ValueError:
        return JsonResponse({"ok": False, "error": "잘못된 index"}, status=400)
    if not 0 <= idx < scan.finding_count:
        # 범위 밖 index 를 받아주면 조치대상 집계가 실재하지 않는 항목만큼 어긋난다.
        return JsonResponse({"ok": False, "error": "범위 밖 index"}, status=400)
    status = request.POST.get("status", "")
    if status not in AUDIT_STATES:
        return JsonResponse({"ok": False, "error": "알 수 없는 상태"}, status=400)
    before = scan.audit.get(str(idx), "")
    scan.set_audit(idx, status)
    if before != status:
        from .models import AuditEvent
        AuditEvent.objects.create(scan=scan, idx=idx, before=before, after=status)
    return JsonResponse({"ok": True, "index": idx, "status": status})


@require_POST
def set_audit_bulk(request, pk: int):
    """여러 이슈를 한 번에 판정한다.

    같은 sink·같은 파일에서 수십 건이 함께 나오는 게 정상이고, 그걸 하나씩 누르는
    일은 실무에서 하지 않는다. 필터로 좁힌 결과를 통째로 판정하는 게 실제 사용법이다.
    """
    scan = get_object_or_404(Scan, pk=pk)
    status = request.POST.get("status", "")
    if status not in AUDIT_STATES:
        return JsonResponse({"ok": False, "error": "알 수 없는 상태"}, status=400)
    idxs = {int(x) for x in request.POST.getlist("index") if x.lstrip("-").isdigit()}
    idxs = {i for i in idxs if 0 <= i < scan.finding_count}
    if not idxs:
        return JsonResponse({"ok": False, "error": "대상 없음"}, status=400)
    # 같은 근거로 한꺼번에 내리는 판정이라 의견도 같이 남길 수 있어야 한다.
    # 발주처 검수에서 묻는 것은 "왜 오탐인가"이지 "몇 건인가"가 아니다.
    #
    # 다만 이미 적혀 있는 의견은 기본적으로 건드리지 않는다. 메모는 이력이 없어서
    # 덮어쓰면 복구할 방법이 없고, 개별로 공들여 쓴 근거가 일괄 한 번에 사라진다.
    # 덮어쓰려면 호출부가 overwrite 를 명시해야 한다.
    note = (request.POST.get("note", "") or "").strip()[:4000]
    overwrite = request.POST.get("overwrite") in ("1", "true", "on")
    from .models import AuditEvent
    a = scan.audit
    notes = scan.audit_notes if note else None
    kept = 0                      # 기존 의견이 있어 건너뛴 건수 — 화면에 알려 준다
    events = []
    for i in idxs:
        if note:
            if notes.get(str(i)) and not overwrite:
                kept += 1
            else:
                notes[str(i)] = note
        before = a.get(str(i), "")
        if before == status:
            continue
        events.append(AuditEvent(scan=scan, idx=i, before=before, after=status, bulk=True))
        if status:
            a[str(i)] = status
        else:
            a.pop(str(i), None)
    scan.audit_json = json.dumps(a)
    fields = ["audit_json"]
    if note:
        scan.audit_notes_json = json.dumps(notes)
        fields.append("audit_notes_json")
    scan.save(update_fields=fields)
    AuditEvent.objects.bulk_create(events, batch_size=500)
    return JsonResponse({"ok": True, "count": len(idxs), "status": status,
                         "note": note, "note_kept": kept})


@require_POST
def set_audit_note(request, pk: int):
    """감사자 의견 메모 저장 — 평문으로만 저장하고 표시 시 escape 한다(HTML 렌더 안 함)."""
    scan = get_object_or_404(Scan, pk=pk)
    try:
        idx = int(request.POST.get("index", ""))
    except ValueError:
        return JsonResponse({"ok": False, "error": "잘못된 index"}, status=400)
    note = request.POST.get("note", "")
    scan.set_audit_note(idx, note)
    return JsonResponse({"ok": True, "index": idx, "note": scan.audit_notes.get(str(idx), "")})


@require_POST
def ai_ask(request, pk: int):
    """AI 분석 패널 — 현재 선택된 이슈의 맥락(규칙·흐름·주변 코드)을 자동으로 붙여 묻는다.

    키가 없으면 실패가 아니라 안내를 돌려준다(트리아지와 같은 원칙: 부가 기능).
    """
    from ..triage import PRESETS, TriageUnavailable, ask, available
    from . import config as appcfg
    scan = get_object_or_404(Scan, pk=pk)
    try:
        idx = int(request.POST.get("index", ""))
    except ValueError:
        return JsonResponse({"ok": False, "error": "잘못된 index"}, status=400)
    findings = scan.findings
    if not (0 <= idx < len(findings)):
        return JsonResponse({"ok": False, "error": "없는 이슈"}, status=404)
    finding = findings[idx]
    finding["audit"] = scan.audit.get(str(idx), "")
    preset = request.POST.get("preset", "explain")
    if preset not in PRESETS and not request.POST.get("question"):
        return JsonResponse({"ok": False, "error": "알 수 없는 프리셋"}, status=400)
    prov = request.POST.get("provider") or None
    avail = available()
    eff_prov = prov or (avail[0] if avail else None)   # 자동일 때 실제 선택될 프로바이더
    try:
        answer, provider = ask(
            finding, scan.sources, preset=preset,
            question=request.POST.get("question") or None,
            provider=prov, model=appcfg.model_for(eff_prov),
        )
    except TriageUnavailable as e:
        return JsonResponse({"ok": False, "unavailable": True, "error": str(e)})
    except Exception as e:  # 프로바이더 오류는 패널에 그대로 보여준다
        return JsonResponse({"ok": False, "error": f"{type(e).__name__}: {e}"})
    return JsonResponse({"ok": True, "answer": answer, "provider": provider, "preset": preset})


@never_cache
def sarif_download(request, pk: int):
    scan = get_object_or_404(Scan, pk=pk)
    if _lang(request) == "en":
        # 저장된 sarif_json 은 KO 메시지라 EN 은 번역해 재생성한다(파일 경로는 이미 상대경로).
        findings = _findings_from_scan(scan)
        for f in findings:
            f.message = tr(f.message, "en")
        body = json.dumps(to_sarif(findings), indent=2, ensure_ascii=False)
    else:
        body = scan.sarif_json
    resp = HttpResponse(body, content_type="application/json")
    resp["Content-Disposition"] = _attachment(f"cpguard-scan-{pk}.sarif")
    return resp


@never_cache
def export_csv(request, pk: int):
    """표 형태 내보내기 — 보고서·엑셀 정리를 위한 실무 기능."""
    scan = get_object_or_404(Scan, pk=pk)
    lang = _lang(request)
    audit = scan.audit
    resp = HttpResponse(content_type="text/csv; charset=utf-8-sig")
    resp["Content-Disposition"] = _attachment(f"cpguard-scan-{pk}.csv")
    resp.write("﻿")  # 엑셀 한글 깨짐 방지
    w = csv.writer(resp)
    if lang == "en":
        w.writerow(["No", "Severity", "Rule", "CWE", "OWASP", "File", "Line",
                    "Description", "LLM verdict", "Audit", "Flow steps"])
    else:
        w.writerow(["번호", "위험도", "규칙", "CWE", "OWASP", "파일", "라인",
                    "설명", "LLM판정", "감사상태", "흐름단계수"])
    from ..report.excel import csv_safe   # 파일명·코드가 엑셀 수식으로 실행되지 않게
    for f in scan.findings:
        w.writerow([csv_safe(v) for v in
                    [f["id"], f["severity"], f["rule_id"], f["cwe"], f.get("owasp", ""),
                     f["file"], f["line"], tr(f["message"], lang), f.get("verdict") or "",
                     audit.get(str(f["id"]), ""), len(f["steps"])]])
    return resp


def _findings_from_scan(scan: Scan) -> list[Finding]:
    """저장된 JSON 을 Finding 객체로 되살린다 (엑셀 리포터가 Finding 을 받는다)."""
    from ..ir import Loc
    from ..report.finding import Step
    out: list[Finding] = []
    for d in scan.findings:
        steps = [
            Step(s["kind"], Loc(file=s["file"], start_line=s["line"], start_col=0,
                                end_line=s["line"], end_col=0, start_byte=0, end_byte=0),
                 s["code"])
            for s in d.get("steps", [])
        ] or [Step("match", Loc(file=d["file"], start_line=d["line"], start_col=0,
                                end_line=d["line"], end_col=0, start_byte=0, end_byte=0), "")]
        out.append(Finding(
            rule_id=d["rule_id"], message=d["message"], severity=d["severity"],
            cwe=d.get("cwe", ""), owasp=d.get("owasp", ""), steps=steps,
            verdict=d.get("verdict"), confidence=d.get("confidence"),
            triage_reason=d.get("triage_reason"), triage_provider=d.get("triage_provider"),
            precision=d.get("precision", "high"), fp_hint=bool(d.get("fp_hint", False)),
            matched_value=d.get("matched_value"), category=d.get("category", "flow"),
            uncertain=bool(d.get("uncertain")),
        ))
    return out


@never_cache
def export_xlsx(request, pk: int):
    """고객 제출용 분석목록표 — 조치여부/조치방법 컬럼과 표준 이슈 의견이 들어간다."""
    from ..report import excel
    scan = get_object_or_404(Scan, pk=pk)
    lang = _lang(request)
    findings = _findings_from_scan(scan)
    tmp = Path(tempfile.mkdtemp(prefix="cpguard_xlsx_")) / "out.xlsx"
    try:
        excel.write_workbook(findings, tmp, project=Path(scan.name).stem, audit=scan.audit,
                             lang=lang, standards=_stds(request, scan))
        data = tmp.read_bytes()
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)
    stem = Path(scan.name).stem
    fname = _download_name(stem, "analysis-sheet" if lang == "en" else "소스코드_취약점진단_분석목록표", "xlsx")
    resp = HttpResponse(
        data, content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    resp["Content-Disposition"] = _attachment(fname)
    return resp


def delete(request, pk: int):
    if request.method == "POST":
        get_object_or_404(Scan, pk=pk).delete()
    return redirect("index")
