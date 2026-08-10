WITH_MPROJ ?= true
ifeq ($(WITH_MPROJ),true)

################
# Configuration options
################

# Fine-grained control over build-time pre-translation
MPROJ_PRETRANSLATE ?= true
ifeq ($(MPROJ_PRETRANSLATE),true)
MPROJ_PRETRANSLATE_ODEX ?= true
MPROJ_PRETRANSLATE_BOOT_OAT ?= true
MPROJ_PRETRANSLATE_BINARY ?= true
MPROJ_PRETRANSLATE_APK ?= true

# Whitelist of paths to pre-translate in the system image. This allows limiting
# the set of pre-translated libraries to reduce the system image size.
MPROJ_PRETRANSLATE_WHITELIST ?=
endif

# Fine-grained control over on-device pre-translation
MPROJ_PRETRANSLATE_ON_DEVICE ?= true
ifeq ($(MPROJ_PRETRANSLATE_ON_DEVICE),true)
# Currently disabled due to neverallow sepolicy rules
MPROJ_PRETRANSLATE_ON_DEVICE_ODEX ?= false
MPROJ_PRETRANSLATE_ON_DEVICE_BINARY ?= true
MPROJ_PRETRANSLATE_ON_DEVICE_APK ?= true

# Whether to force pre-translation on app installation. Otherwise it runs in
# the background like dexopt.
MPROJ_PRETRANS_ON_INSTALL ?= true
endif

################
# Core functionality
################

PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.enabled=1

ifeq ($(TARGET_BUILD_VARIANT),user)
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.debug=off
else
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.debug=info \
    mproj.log_dir="/data/mproj/log"
PRODUCT_COPY_FILES += \
    vendor/amanieu/mproj/init/mproj-debug.rc:system/etc/init/mproj-debug.rc:amanieu
endif

PRODUCT_COPY_FILES += \
    vendor/amanieu/mproj/init/mproj-binfmt.rc:system/etc/init/mproj-binfmt.rc:amanieu

PRODUCT_ARTIFACT_PATH_REQUIREMENT_ALLOWED_LIST += \
    system/etc/init/mproj-binfmt.rc \
    system/etc/init/mproj-debug.rc \
    system/bin/mproj_translator

PRODUCT_PACKAGES += mproj_translator

# Force any prefer32 targets to be compiled as 64 bit.
FORCE_MULTILIB_FIRST_ON_DEVICE := true

# Use 64-bit system servers
TARGET_ENABLE_MEDIADRM_64 := true

# Use 64-bit dex2oat for better dexopt time.
PRODUCT_PROPERTY_OVERRIDES += \
    dalvik.vm.dex2oat64.enabled=true

SYSTEM_EXT_PUBLIC_SEPOLICY_DIRS += vendor/amanieu/mproj/sepolicy/system/public
SYSTEM_EXT_PRIVATE_SEPOLICY_DIRS += vendor/amanieu/mproj/sepolicy/system/private
BOARD_SEPOLICY_DIRS += vendor/amanieu/mproj/sepolicy/vendor

################
# System image pre-translation
################

# Build-time pre-translation definitions
MPROJ_PRETRANSLATOR := vendor/amanieu/mproj/prebuilts/mproj_pretranslator.x86_64
define mproj-pretranslate
$(hide) $(MPROJ_PRETRANSLATOR) -j 2 --input-file-name=$(1) --output-file-name=$(2)
endef
define mproj-pretranslate-apk
$(hide) $(MPROJ_PRETRANSLATOR) -j 2 --apk --input-file-name=$(1) --output-file-name=$(2)
endef
define mproj-pretranslate-sym
$(hide) $(MPROJ_PRETRANSLATOR) -j 2 --input-file-name=$(1) --extra-symbols=$(2) --output-file-name=$(3)
endef

# Only pre-translate a whitelisted set of file to reduce system image size.
ifneq ($(MPROJ_PRETRANSLATE_WHITELIST),)
MPROJ_PRETRANSLATE_WHITELIST_RULES := $(shell grep -o '^[^#]*' $(MPROJ_PRETRANSLATE_WHITELIST))
define mproj-pretranslate-whitelisted
$(filter $(MPROJ_PRETRANSLATE_WHITELIST_RULES),$(notdir $(1)))
endef
else
define mproj-pretranslate-whitelisted
$(1)
endef
endif

################
# On-device pre-translation
################

ifeq ($(MPROJ_PRETRANSLATE_ON_DEVICE),true)

SYSTEM_EXT_PRIVATE_SEPOLICY_DIRS += vendor/amanieu/mproj/sepolicy/pretranslator

PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans.max_size=67108864

ifeq ($(MPROJ_PRETRANS_ON_INSTALL),true)
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans_on_install=true
else
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans_on_install=false
endif

ifeq ($(TARGET_BUILD_VARIANT),user)
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans.debug=off
else
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans.debug=info \
    mproj.pretrans.log_dir="/data/mproj/pretrans_log"
endif

PRODUCT_ARTIFACT_PATH_REQUIREMENT_ALLOWED_LIST += \
    system/bin/mproj_pretranslator

PRODUCT_PACKAGES += mproj_pretranslator

ifeq ($(MPROJ_PRETRANSLATE_ON_DEVICE_ODEX),true)
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans.odex=true
endif
ifeq ($(MPROJ_PRETRANSLATE_ON_DEVICE_BINARY),true)
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans.lib=true
endif
ifeq ($(MPROJ_PRETRANSLATE_ON_DEVICE_APK),true)
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \
    mproj.pretrans.apk=true
endif

endif # MPROJ_PRETRANSLATE_ON_DEVICE

endif # WITH_MPROJ
