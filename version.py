"""Single source of truth for application name/version metadata."""

APP_NAME = "IS-MalwareLab"
APP_COMPANY = "ТОВ «CyberTech Solutions»"
APP_STAGE = "release"

VERSION_MAJOR = 0
VERSION_MINOR = 5
VERSION_PATCH = 4
VERSION_BUILD = 1

# Derived from VERSION_MAJOR/MINOR/PATCH/BUILD so there is only one place to
# bump on release instead of keeping a string and four numbers in sync by hand.
APP_VERSION = f"{VERSION_MAJOR}.{VERSION_MINOR}.{VERSION_PATCH}.{VERSION_BUILD}"
APP_VERSION_LABEL = f"{VERSION_MAJOR}.{VERSION_MINOR}.{VERSION_PATCH} (build {VERSION_BUILD})"
