TARGET := iphone:clang:latest:14.0
ARCHS := arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME := CyberAuth
CyberAuth_FILES := Sources/CYBKeyClient.m Sources/CYBAuthGate.m Sources/CYBAuthBootstrap.m
CyberAuth_CFLAGS := -fobjc-arc
CyberAuth_FRAMEWORKS := Foundation UIKit Security
CyberAuth_LDFLAGS := -framework Foundation -framework UIKit -framework Security

include $(THEOS_MAKE_PATH)/library.mk
