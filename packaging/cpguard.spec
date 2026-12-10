# PyInstaller 스펙 · CPGuard 데스크톱 앱 번들
#
# 빌드:  pyinstaller packaging/cpguard.spec --noconfirm
# 산출:  dist/CPGuard/CPGuard.exe  (onedir · 시작이 빠르고 백신 오탐이 적다)
#
# Django 는 설정·앱을 문자열로 늦게 불러오므로 hiddenimports 로 명시해야 한다.
# tree-sitter 문법은 컴파일된 확장 모듈이라 collect_dynamic_libs 로 함께 담는다.

from pathlib import Path

from PyInstaller.utils.hooks import (collect_all, collect_data_files,
                                     collect_dynamic_libs, collect_submodules)

datas = []
binaries = []
hiddenimports = []

# 우리 패키지의 데이터: 탐지 규칙, 웹 템플릿, 마이그레이션
datas += [
    ("../cpguard/specs", "cpguard/specs"),
    ("../cpguard/patterns", "cpguard/patterns"),
    ("../cpguard/web/templates", "cpguard/web/templates"),
    ("../cpguard/web/migrations", "cpguard/web/migrations"),
    ("../cpguard/web/guide.md", "cpguard/web"),
    ("../cpguard/report/fonts", "cpguard/report/fonts"),
]

# tree-sitter 문법 (컴파일된 확장 모듈)
# 손으로 적은 목록은 언어를 늘릴 때마다 잊는다 · 실제로 loader 가 임포트하는 모듈을
# 소스에서 뽑아 쓴다. 빠지면 설치본에서 그 언어만 조용히 동작하지 않는다.
import re as _re
_loader = (Path(SPECPATH).parent / "cpguard" / "parse" / "loader.py").read_text(encoding="utf-8")
_grammars = sorted(set(_re.findall(r"^import (tree_sitter\w*)", _loader, _re.M)))
# 개수를 숫자로 적어 두면 언어를 빼거나 더할 때마다 틀린다(PHP 를 내린 뒤 12 가 남아 빌드가 멈췄다).
# 의존성 목록이 정본이다 · loader 가 임포트하는 문법 수가 pyproject 의 문법 패키지 수와 같아야 한다.
_deps = _re.findall(r'^\s*"(tree-sitter-[\w-]+)"',
                    (Path(SPECPATH).parent / "pyproject.toml").read_text(encoding="utf-8"), _re.M)
assert _grammars and len(_grammars) == len(_deps), f"tree-sitter 문법이 의존성과 어긋난다: {_grammars} vs {_deps}"
for mod in ["tree_sitter"] + _grammars:
    binaries += collect_dynamic_libs(mod)
    datas += collect_data_files(mod)
    hiddenimports.append(mod)

# Django 는 동적 임포트가 많다
# Django 는 템플릿태그·백엔드·체크 등을 문자열로 늦게 불러온다. 개별 지정으로는 계속
# 빠지는 것이 나오므로 서브모듈을 통째로 수집한다(내장 django 훅은 우리가 무력화했다).
hiddenimports += collect_submodules("django")
hiddenimports += collect_submodules("cpguard")
hiddenimports += [
    "cpguard.web.settings",
    "cpguard.web.urls",
    "cpguard.web.views",
    "cpguard.web.models",
    "django.contrib.contenttypes",
    "django.contrib.contenttypes.apps",
    "django.contrib.contenttypes.migrations",
    "django.db.backends.sqlite3",
    "django.db.backends.sqlite3.base",
    "django.template.backends.django",
    "django.middleware.security",
    "django.middleware.common",
    "django.middleware.csrf",
    "django.middleware.clickjacking",
    "django.core.management.commands.migrate",
    "django.core.management.commands.runserver",
    "yaml",
]
datas += collect_data_files("django", include_py_files=False)

# pywebview: 백엔드(edgechromium/winforms)를 실행 시점에 동적 로드하므로 통째로 담는다.
# Windows 백엔드는 pythonnet(clr) 위에서 동작한다.
for mod in ("webview", "clr_loader", "pythonnet"):
    try:
        d, b, h = collect_all(mod)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass
hiddenimports += [
    "webview.platforms.edgechromium",
    "webview.platforms.winforms",
    "clr",
]

# 산출물 라이브러리 · 템플릿·폰트 같은 데이터 파일까지 필요해 통째로 담는다.
# python-docx 는 기본 .docx 템플릿을 패키지 데이터로 들고 있어 collect_all 이 필수다.
for mod in ("reportlab", "docx"):
    try:
        d, b, h = collect_all(mod)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

# 선택 의존성(있으면 담고 없으면 건너뜀) · LLM 프로바이더
for optional in ("anthropic", "openai", "google.genai"):
    try:
        hiddenimports += collect_submodules(optional)
    except Exception:
        pass

# conda 파이썬은 CPython 확장 모듈이 의존하는 DLL 을 Library/bin 에 둔다.
# PyInstaller 는 이 위치를 자동으로 뒤지지 않으므로 명시적으로 담아야 한다.
# 빠지면 번들에서 "DLL load failed while importing _ssl / _ctypes / _sqlite3" 로 죽는다.
import pathlib as _pl
import sys as _sys

# conda 채널마다 이름이 달라(ffi-8.dll vs libffi-8.dll) 두 형태를 모두 본다
_NEEDED = ("libssl-3*.dll", "libcrypto-3*.dll", "ffi*.dll", "libffi*.dll",
           "sqlite3.dll", "liblzma*.dll", "libbz2*.dll", "zlib*.dll",
           "libexpat*.dll", "libcrypto*.dll", "libssl*.dll",
           # VC++ 런타임 · 클린 머신엔 재배포판이 없다. 빌드머신엔 시스템에 깔려 있어
           # PyInstaller 가 일부만 담기 쉬우므로(특히 msvcp140.dll, vcruntime140_1.dll)
           # 전부 명시 동봉한다. 빠지면 클린 VM 에서 로더 단계에 조용히 죽는다.
           "vcruntime140*.dll", "msvcp140*.dll", "concrt140*.dll", "vccorlib140*.dll")
# 환경 루트와 Library/bin 양쪽을 뒤진다(conda 는 두 곳에 흩어 둔다)
for _dir in (_pl.Path(_sys.prefix), _pl.Path(_sys.prefix) / "Library" / "bin"):
    if _dir.is_dir():
        for _pat in _NEEDED:
            for _p in _dir.glob(_pat):
                binaries.append((str(_p), "."))

a = Analysis(
    ["../cpguard/desktop.py"],
    pathex=[".."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=["packaging/hooks"],
    excludes=["tkinter", "matplotlib", "numpy", "pytest", "PyInstaller"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CPGuard",
    console=False,          # 창 앱이므로 콘솔 숨김
    disable_windowed_traceback=False,
    icon="../assets/cpguard.ico",
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,              # UPX 압축은 백신 오탐을 유발해 끈다
    name="CPGuard",
)
