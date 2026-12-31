TARGET := iphone:clang:latest:14.0
ARCHS := arm64
INSTALL_TARGET_PROCESSES :=

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := CyberAuth
CyberAuth_FILES := Sources/CYBKeyClient.m Sources/CYBAuthGate.m
CyberAuth_CFLAGS := -fobjc-arc
CyberAuth_FRAMEWORKS := Foundation UIKit Security
CyberAuth_LDFLAGS := -framework Foundation -framework UIKit -framework Security

include $(THEOS_MAKE_PATH)/tweak.mk
