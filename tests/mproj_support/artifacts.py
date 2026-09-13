from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
RUNTIME = PROJECT_ROOT / "mproj/integration-package/linux/files/mproj_translator"
PRETRANSLATOR = (
    PROJECT_ROOT / "mproj/integration-package/linux/files/mproj_pretranslator"
)
CACHE_NAME = PROJECT_ROOT / "cachename.txt"
REAL_CACHES = (
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-mproj-state-20260809/libfmodex.so/mproj-cache/libfmodex.so.mproj",
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-mproj-state-20260809/libMBExpMobile.so/mproj-cache/libMBExpMobile.so.mproj",
)
REAL_SOURCES = (
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-apk-20260801/source-libraries/armeabi-v7a/libfmodex.so",
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-apk-20260801/source-libraries/armeabi-v7a/libMBExpMobile.so",
)
