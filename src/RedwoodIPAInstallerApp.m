/*
 * RedwoodIPAInstallerApp.m -- Native iOS 26.6.2 (NX789J / HakIOS) IPA Installer App.
 *
 * Features:
 *   - Registers as Owner for .ipa (com.apple.itunes.ipa): tapping an .ipa in Safari
 *     or Files opens an Android-style confirmation & install sheet directly.
 *   - In-app file picker (UIDocumentPickerViewController) to choose local .ipa files.
 *   - Installed apps list under /var/jb/Applications with Open / Resign / Uninstall.
 *   - Spawns bundled setuid-root rw-ipainst-helper via posix_spawn() (zero PrivateFrameworks
 *     static linkage, zero idle timers/polling, zero shell execution).
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <errno.h>
#include <fcntl.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static NSString *const kHelperBinaryName = @"rw-ipainst-helper";
static NSString *const kFpArmedMarker = @"/private/var/containers/Bundle/Application/.rw_fpdec_armed";
static NSString *const kUiOpenBinary = @"/var/jb/usr/bin/uiopen";

/* ---- Formatting & App Launch Helpers ---- */

static NSString *rwFormatBytes(uint64_t bytes) {
    double val = (double)bytes;
    if (bytes < 1024ULL) {
        return [NSString stringWithFormat:@"%llu B", (unsigned long long)bytes];
    }
    if (bytes < 1024ULL * 1024ULL) {
        return [NSString stringWithFormat:@"%.1f KB", val / 1024.0];
    }
    if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        return [NSString stringWithFormat:@"%.1f MB", val / (1024.0 * 1024.0)];
    }
    return [NSString stringWithFormat:@"%.2f GB", val / (1024.0 * 1024.0 * 1024.0)];
}

static void rwOpenBundleID(NSString *bundleID) {
    if (bundleID.length == 0) return;

    /* Dynamic runtime lookup only -- zero static PrivateFrameworks link */
    Class wsCls = objc_getClass("LSApplicationWorkspace");
    if (wsCls != Nil) {
        SEL sDef = sel_registerName("defaultWorkspace");
        SEL sOpen = sel_registerName("openApplicationWithBundleID:");
        if ([wsCls respondsToSelector:sDef]) {
            id ws = ((id (*)(Class, SEL))objc_msgSend)(wsCls, sDef);
            if (ws != nil && [ws respondsToSelector:sOpen]) {
                BOOL ok = ((BOOL (*)(id, SEL, id))objc_msgSend)(ws, sOpen, bundleID);
                if (ok) return;
            }
        }
    }

    const char *uiopen = [kUiOpenBinary fileSystemRepresentation];
    if (access(uiopen, X_OK) == 0) {
        NSString *bidCopy = [bundleID copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            char *argv[] = {
                (char *)uiopen,
                (char *)"--bundleid",
                (char *)[bidCopy UTF8String],
                NULL
            };
            pid_t pid = -1;
            posix_spawnattr_t attr;
            if (posix_spawnattr_init(&attr) == 0) {
                (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
                if (posix_spawn(&pid, uiopen, NULL, &attr, argv, environ) == 0 && pid > 0) {
                    int st = 0;
                    (void)waitpid(pid, &st, 0);
                }
                posix_spawnattr_destroy(&attr);
            }
        });
    }
}

/* ---- Bundled Helper Process Runner ---- */

@interface RWHelperRunner : NSObject
+ (NSString *)helperPath;
+ (void)runWithArguments:(NSArray<NSString *> *)args
              onProgress:(void (^)(int pct, NSString *message))progressBlock
              completion:(void (^)(BOOL ok, NSDictionary *result, NSString *errCode, NSString *errMsg))completionBlock;
@end

@implementation RWHelperRunner

+ (NSString *)helperPath {
    NSString *bundleDir = [[NSBundle mainBundle] bundlePath];
    return [bundleDir stringByAppendingPathComponent:kHelperBinaryName];
}

+ (void)runWithArguments:(NSArray<NSString *> *)args
              onProgress:(void (^)(int pct, NSString *message))progressBlock
              completion:(void (^)(BOOL ok, NSDictionary *result, NSString *errCode, NSString *errMsg))completionBlock {
    NSString *helper = [self helperPath];
    NSArray<NSString *> *argsCopy = [args copy];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        const char *exe = [helper fileSystemRepresentation];
        if (access(exe, X_OK) != 0) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completionBlock) {
                    completionBlock(NO, nil, @"ERR_HELPER_MISSING",
                        [NSString stringWithFormat:@"缺少助手组件: %@", helper]);
                }
            });
            return;
        }

        int pipefd[2] = { -1, -1 };
        if (pipe(pipefd) != 0) {
            int saved = errno;
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completionBlock) {
                    completionBlock(NO, nil, @"ERR_PIPE",
                        [NSString stringWithFormat:@"创建通信管道失败 (%s)", strerror(saved)]);
                }
            });
            return;
        }
        (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

        posix_spawn_file_actions_t fa;
        if (posix_spawn_file_actions_init(&fa) != 0) {
            close(pipefd[0]);
            close(pipefd[1]);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completionBlock) {
                    completionBlock(NO, nil, @"ERR_SPAWN", @"初始化进程属性失败");
                }
            });
            return;
        }

        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            (void)posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO);
            (void)posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
        }
        (void)posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
        (void)posix_spawn_file_actions_addclose(&fa, pipefd[0]);
        (void)posix_spawn_file_actions_addclose(&fa, pipefd[1]);

        NSUInteger argc = 1u + argsCopy.count;
        char **argv = (char **)calloc(argc + 1u, sizeof(char *));
        if (argv == NULL) {
            if (devnull >= 0) close(devnull);
            close(pipefd[0]);
            close(pipefd[1]);
            posix_spawn_file_actions_destroy(&fa);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completionBlock) {
                    completionBlock(NO, nil, @"ERR_NOMEM", @"内存分配失败");
                }
            });
            return;
        }

        argv[0] = (char *)exe;
        for (NSUInteger i = 0u; i < argsCopy.count; i++) {
            argv[i + 1u] = (char *)[argsCopy[i] UTF8String];
        }
        argv[argc] = NULL;

        posix_spawnattr_t attr;
        pid_t pid = -1;
        int sp = -1;
        if (posix_spawnattr_init(&attr) == 0) {
            (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
            sp = posix_spawn(&pid, exe, &fa, &attr, argv, environ);
            posix_spawnattr_destroy(&attr);
        }
        free(argv);
        posix_spawn_file_actions_destroy(&fa);
        if (devnull >= 0) close(devnull);
        close(pipefd[1]);

        if (sp != 0 || pid <= 0) {
            close(pipefd[0]);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completionBlock) {
                    completionBlock(NO, nil, @"ERR_SPAWN",
                        [NSString stringWithFormat:@"启动安装助手失败 (%s)", strerror(sp)]);
                }
            });
            return;
        }

        NSMutableData *lineBuf = [NSMutableData data];
        NSDictionary *parsedResult = nil;
        NSString *errCode = nil;
        NSString *errMsg = nil;
        uint8_t chunk[4096];

        for (;;) {
            ssize_t nr = read(pipefd[0], chunk, sizeof(chunk));
            if (nr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (nr == 0) break;
            [lineBuf appendBytes:chunk length:(NSUInteger)nr];

            for (;;) {
                const uint8_t *bytes = (const uint8_t *)lineBuf.bytes;
                NSUInteger len = lineBuf.length;
                const void *nl = memchr(bytes, '\n', len);
                if (nl == NULL) break;
                NSUInteger lineLen = (NSUInteger)((const uint8_t *)nl - bytes);
                NSString *line = [[NSString alloc] initWithBytes:bytes length:lineLen encoding:NSUTF8StringEncoding];
                [lineBuf replaceBytesInRange:NSMakeRange(0u, lineLen + 1u) withBytes:NULL length:0u];

                if (line.length == 0) continue;

                if ([line hasPrefix:@"PROGRESS "]) {
                    NSString *rest = [line substringFromIndex:9u];
                    NSRange spRange = [rest rangeOfString:@" "];
                    int pct = 0;
                    NSString *msg = @"";
                    if (spRange.location != NSNotFound) {
                        pct = [[rest substringToIndex:spRange.location] intValue];
                        msg = [rest substringFromIndex:spRange.location + 1u];
                    } else {
                        pct = [rest intValue];
                    }
                    if (progressBlock) {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            progressBlock(pct, msg);
                        });
                    }
                } else if ([line hasPrefix:@"RESULT "]) {
                    NSString *jsonStr = [line substringFromIndex:7u];
                    NSData *jdata = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
                    if (jdata != nil) {
                        id obj = [NSJSONSerialization JSONObjectWithData:jdata options:0 error:nil];
                        if ([obj isKindOfClass:[NSDictionary class]]) {
                            parsedResult = (NSDictionary *)obj;
                        }
                    }
                } else if ([line hasPrefix:@"ERROR "]) {
                    NSString *rest = [line substringFromIndex:6u];
                    NSRange spRange = [rest rangeOfString:@" "];
                    if (spRange.location != NSNotFound) {
                        errCode = [rest substringToIndex:spRange.location];
                        errMsg = [rest substringFromIndex:spRange.location + 1u];
                    } else {
                        errCode = rest;
                        errMsg = @"操作失败";
                    }
                }
            }
        }
        close(pipefd[0]);

        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        bool exitedOk = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        BOOL ok = (exitedOk && parsedResult != nil && [parsedResult[@"ok"] boolValue]);

        if (!ok && errMsg == nil) {
            errCode = @"ERR_EXIT";
            errMsg = [NSString stringWithFormat:@"助手异常退出 (status=%d)", status];
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            if (completionBlock) {
                completionBlock(ok, parsedResult, errCode, errMsg);
            }
        });
    });
}

@end

/* ---- Android-Style Package Installer Confirmation Sheet ---- */

@interface RWInstallSheetViewController : UIViewController <UIAdaptivePresentationControllerDelegate>
@property (nonatomic, copy) NSString *ipaPath;
@property (nonatomic, copy) NSString *tempCleanupPath;
@property (nonatomic, strong) NSURL *securityScopedURL;
@property (nonatomic, assign) BOOL canDeleteSource;
@property (nonatomic, copy) void (^onDidFinishInstall)(BOOL installed);

@property (nonatomic, strong) UIImageView *iconView;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *subtitleLabel;
@property (nonatomic, strong) UILabel *badgeLabel;
@property (nonatomic, strong) UILabel *detailsLabel;
@property (nonatomic, strong) UIStackView *optionsStack;
@property (nonatomic, strong) UISwitch *fpdecSwitch;
@property (nonatomic, strong) UISwitch *deleteSourceSwitch;
@property (nonatomic, strong) UIView *fpdecRow;
@property (nonatomic, strong) UIView *deleteRow;
@property (nonatomic, strong) UIProgressView *progressBar;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, strong) UIButton *cancelButton;
@property (nonatomic, strong) UIButton *primaryButton;

@property (nonatomic, copy) NSString *tempIconPath;
@property (nonatomic, strong) NSDictionary *inspectResult;
@property (nonatomic, copy) NSString *installedBundleID;
@property (nonatomic, assign) BOOL installing;
@property (nonatomic, assign) BOOL installSucceeded;
@end

@implementation RWInstallSheetViewController

- (void)dealloc {
    [self cleanupTempFilesAndScope];
}

- (void)cleanupTempFilesAndScope {
    if (self.tempIconPath.length > 0) {
        [[NSFileManager defaultManager] removeItemAtPath:self.tempIconPath error:nil];
        self.tempIconPath = nil;
    }
    if (self.tempCleanupPath.length > 0) {
        [[NSFileManager defaultManager] removeItemAtPath:self.tempCleanupPath error:nil];
        self.tempCleanupPath = nil;
    }
    if (self.securityScopedURL != nil) {
        [self.securityScopedURL stopAccessingSecurityScopedResource];
        self.securityScopedURL = nil;
    }
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];

    if (self.sheetPresentationController != nil) {
        self.sheetPresentationController.delegate = self;
        self.sheetPresentationController.detents = @[
            [UISheetPresentationControllerDetent mediumDetent],
            [UISheetPresentationControllerDetent largeDetent]
        ];
        self.sheetPresentationController.prefersGrabberVisible = YES;
        self.sheetPresentationController.preferredCornerRadius = 24.0;
    }

    [self buildUI];
    [self startInspect];
}

- (UIView *)makeSwitchRowWithTitle:(NSString *)title switchOut:(UISwitch * __strong *)swOut {
    UIView *row = [[UIView alloc] init];
    row.translatesAutoresizingMaskIntoConstraints = NO;

    UILabel *lbl = [[UILabel alloc] init];
    lbl.translatesAutoresizingMaskIntoConstraints = NO;
    lbl.text = title;
    lbl.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightRegular];
    lbl.textColor = [UIColor labelColor];
    lbl.numberOfLines = 2;

    UISwitch *sw = [[UISwitch alloc] init];
    sw.translatesAutoresizingMaskIntoConstraints = NO;
    *swOut = sw;

    [row addSubview:lbl];
    [row addSubview:sw];
    [NSLayoutConstraint activateConstraints:@[
        [lbl.leadingAnchor constraintEqualToAnchor:row.leadingAnchor],
        [lbl.trailingAnchor constraintLessThanOrEqualToAnchor:sw.leadingAnchor constant:-12.0],
        [lbl.topAnchor constraintGreaterThanOrEqualToAnchor:row.topAnchor constant:4.0],
        [lbl.bottomAnchor constraintLessThanOrEqualToAnchor:row.bottomAnchor constant:-4.0],
        [lbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [sw.trailingAnchor constraintEqualToAnchor:row.trailingAnchor],
        [sw.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [row.heightAnchor constraintGreaterThanOrEqualToConstant:40.0],
    ]];
    return row;
}

- (void)buildUI {
    UILabel *headerTitle = [[UILabel alloc] init];
    headerTitle.translatesAutoresizingMaskIntoConstraints = NO;
    headerTitle.text = @"安装应用";
    headerTitle.font = [UIFont systemFontOfSize:17.0 weight:UIFontWeightSemibold];
    headerTitle.textAlignment = NSTextAlignmentCenter;

    self.iconView = [[UIImageView alloc] init];
    self.iconView.translatesAutoresizingMaskIntoConstraints = NO;
    self.iconView.layer.cornerRadius = 16.0;
    self.iconView.layer.masksToBounds = YES;
    self.iconView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.iconView.contentMode = UIViewContentModeScaleAspectFit;
    self.iconView.tintColor = [UIColor systemBlueColor];
    self.iconView.image = [UIImage systemImageNamed:@"shippingbox.fill"];

    self.titleLabel = [[UILabel alloc] init];
    self.titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.titleLabel.text = [self.ipaPath lastPathComponent] ?: @"正在读取 IPA...";
    self.titleLabel.font = [UIFont systemFontOfSize:19.0 weight:UIFontWeightBold];
    self.titleLabel.numberOfLines = 2;

    self.subtitleLabel = [[UILabel alloc] init];
    self.subtitleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.subtitleLabel.text = @"正在解析包信息...";
    self.subtitleLabel.font = [UIFont systemFontOfSize:13.0];
    self.subtitleLabel.textColor = [UIColor secondaryLabelColor];
    self.subtitleLabel.numberOfLines = 2;

    self.badgeLabel = [[UILabel alloc] init];
    self.badgeLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.badgeLabel.font = [UIFont systemFontOfSize:12.0 weight:UIFontWeightSemibold];
    self.badgeLabel.textColor = [UIColor secondaryLabelColor];
    self.badgeLabel.numberOfLines = 2;
    self.badgeLabel.hidden = YES;

    UIStackView *metaStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.titleLabel, self.subtitleLabel, self.badgeLabel]];
    metaStack.translatesAutoresizingMaskIntoConstraints = NO;
    metaStack.axis = UILayoutConstraintAxisVertical;
    metaStack.spacing = 4.0;

    UIView *infoCard = [[UIView alloc] init];
    infoCard.translatesAutoresizingMaskIntoConstraints = NO;
    infoCard.backgroundColor = [UIColor secondarySystemBackgroundColor];
    infoCard.layer.cornerRadius = 14.0;

    self.detailsLabel = [[UILabel alloc] init];
    self.detailsLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.detailsLabel.font = [UIFont monospacedDigitSystemFontOfSize:13.5 weight:UIFontWeightRegular];
    self.detailsLabel.textColor = [UIColor labelColor];
    self.detailsLabel.numberOfLines = 0;
    self.detailsLabel.text = @"正在检查签名与磁盘空间...";

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    [self.spinner startAnimating];

    [infoCard addSubview:self.detailsLabel];
    [infoCard addSubview:self.spinner];
    [NSLayoutConstraint activateConstraints:@[
        [self.detailsLabel.topAnchor constraintEqualToAnchor:infoCard.topAnchor constant:12.0],
        [self.detailsLabel.leadingAnchor constraintEqualToAnchor:infoCard.leadingAnchor constant:14.0],
        [self.detailsLabel.trailingAnchor constraintEqualToAnchor:infoCard.trailingAnchor constant:-42.0],
        [self.detailsLabel.bottomAnchor constraintEqualToAnchor:infoCard.bottomAnchor constant:-12.0],
        [self.spinner.centerYAnchor constraintEqualToAnchor:infoCard.centerYAnchor],
        [self.spinner.trailingAnchor constraintEqualToAnchor:infoCard.trailingAnchor constant:-14.0],
    ]];

    UISwitch *fpSw = nil;
    self.fpdecRow = [self makeSwitchRowWithTitle:@"尝试使用本机 FairPlay 凭据解密 (cryptid=1)" switchOut:&fpSw];
    self.fpdecSwitch = fpSw;
    self.fpdecSwitch.on = [[NSFileManager defaultManager] fileExistsAtPath:kFpArmedMarker];
    self.fpdecRow.hidden = YES;

    UISwitch *delSw = nil;
    self.deleteRow = [self makeSwitchRowWithTitle:@"安装后删除原 .ipa 文件（节省空间）" switchOut:&delSw];
    self.deleteSourceSwitch = delSw;
    self.deleteSourceSwitch.on = NO;
    self.deleteRow.hidden = !self.canDeleteSource;

    self.optionsStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.fpdecRow, self.deleteRow]];
    self.optionsStack.translatesAutoresizingMaskIntoConstraints = NO;
    self.optionsStack.axis = UILayoutConstraintAxisVertical;
    self.optionsStack.spacing = 6.0;

    self.progressBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    self.progressBar.translatesAutoresizingMaskIntoConstraints = NO;
    self.progressBar.progress = 0.0f;
    self.progressBar.hidden = YES;

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightMedium];
    self.statusLabel.textColor = [UIColor secondaryLabelColor];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.hidden = YES;

    UIButtonConfiguration *cancelCfg = [UIButtonConfiguration tintedButtonConfiguration];
    cancelCfg.title = @"取消";
    cancelCfg.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    self.cancelButton = [UIButton buttonWithConfiguration:cancelCfg primaryAction:nil];
    self.cancelButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.cancelButton addTarget:self action:@selector(onCancelTap) forControlEvents:UIControlEventTouchUpInside];

    UIButtonConfiguration *primCfg = [UIButtonConfiguration filledButtonConfiguration];
    primCfg.title = @"安装";
    primCfg.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    self.primaryButton = [UIButton buttonWithConfiguration:primCfg primaryAction:nil];
    self.primaryButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.primaryButton.enabled = NO;
    [self.primaryButton addTarget:self action:@selector(onPrimaryTap) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *btnStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.cancelButton, self.primaryButton]];
    btnStack.translatesAutoresizingMaskIntoConstraints = NO;
    btnStack.axis = UILayoutConstraintAxisHorizontal;
    btnStack.spacing = 12.0;
    btnStack.distribution = UIStackViewDistributionFillEqually;

    [self.view addSubview:headerTitle];
    [self.view addSubview:self.iconView];
    [self.view addSubview:metaStack];
    [self.view addSubview:infoCard];
    [self.view addSubview:self.optionsStack];
    [self.view addSubview:self.progressBar];
    [self.view addSubview:self.statusLabel];
    [self.view addSubview:btnStack];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [headerTitle.topAnchor constraintEqualToAnchor:safe.topAnchor constant:16.0],
        [headerTitle.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [headerTitle.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],

        [self.iconView.topAnchor constraintEqualToAnchor:headerTitle.bottomAnchor constant:18.0],
        [self.iconView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [self.iconView.widthAnchor constraintEqualToConstant:72.0],
        [self.iconView.heightAnchor constraintEqualToConstant:72.0],

        [metaStack.topAnchor constraintEqualToAnchor:self.iconView.topAnchor],
        [metaStack.leadingAnchor constraintEqualToAnchor:self.iconView.trailingAnchor constant:14.0],
        [metaStack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],
        [metaStack.bottomAnchor constraintGreaterThanOrEqualToAnchor:self.iconView.bottomAnchor],

        [infoCard.topAnchor constraintEqualToAnchor:metaStack.bottomAnchor constant:18.0],
        [infoCard.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [infoCard.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],

        [self.optionsStack.topAnchor constraintEqualToAnchor:infoCard.bottomAnchor constant:12.0],
        [self.optionsStack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [self.optionsStack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],

        [self.progressBar.topAnchor constraintEqualToAnchor:self.optionsStack.bottomAnchor constant:14.0],
        [self.progressBar.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [self.progressBar.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],

        [self.statusLabel.topAnchor constraintEqualToAnchor:self.progressBar.bottomAnchor constant:8.0],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],

        [btnStack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [btnStack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],
        [btnStack.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-16.0],
        [btnStack.heightAnchor constraintEqualToConstant:50.0],
        [btnStack.topAnchor constraintGreaterThanOrEqualToAnchor:self.statusLabel.bottomAnchor constant:16.0],
    ]];
}

- (void)startInspect {
    NSString *tmpIcon = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"rw_ipa_icon_%d_%u.png", (int)getpid(), arc4random()]];
    self.tempIconPath = tmpIcon;

    __weak typeof(self) weakSelf = self;
    [RWHelperRunner runWithArguments:@[@"inspect", self.ipaPath, @"--extract-icon", tmpIcon]
                          onProgress:nil
                          completion:^(BOOL ok, NSDictionary *result, NSString *errCode, NSString *errMsg) {
        __strong typeof(weakSelf) s = weakSelf;
        if (s == nil) return;
        [s.spinner stopAnimating];
        s.spinner.hidden = YES;

        if (!ok || result == nil) {
            s.titleLabel.text = @"无法安装此 IPA";
            s.subtitleLabel.text = errCode ?: @"ERR_BAD_IPA";
            s.detailsLabel.text = errMsg ?: @"未能识别有效的 iOS 应用包";
            s.detailsLabel.textColor = [UIColor systemRedColor];
            return;
        }

        s.inspectResult = result;
        if ([result[@"icon_extracted"] boolValue]) {
            UIImage *img = [UIImage imageWithContentsOfFile:tmpIcon];
            if (img != nil) {
                s.iconView.contentMode = UIViewContentModeScaleAspectFill;
                s.iconView.image = img;
            }
        }

        NSString *name = [result[@"display_name"] description] ?: @"未知应用";
        NSString *bid = [result[@"bundle_id"] description] ?: @"";
        NSString *ver = [result[@"version"] description] ?: @"";
        uint64_t zipSize = [result[@"zip_size"] unsignedLongLongValue];
        uint64_t unpackedSize = [result[@"unpacked_size"] unsignedLongLongValue];
        uint64_t diskFree = [result[@"disk_free"] unsignedLongLongValue];
        BOOL hasSpace = [result[@"has_space"] boolValue];
        BOOL isEnc = [result[@"is_encrypted"] boolValue];
        BOOL exists = [result[@"exists_installed"] boolValue];
        BOOL isProt = [result[@"is_protected"] boolValue];
        BOOL arm64e = [result[@"has_arm64e"] boolValue];
        BOOL arm64 = [result[@"has_arm64"] boolValue];

        s.titleLabel.text = name;
        s.subtitleLabel.text = [NSString stringWithFormat:@"%@  ·  %@",
            ver.length ? [NSString stringWithFormat:@"v%@", ver] : @"版本未知",
            bid.length ? bid : [result[@"app_dir"] description]];

        NSString *archStr = (arm64 && arm64e) ? @"arm64 + arm64e" : (arm64e ? @"arm64e" : (arm64 ? @"arm64" : @"未知架构"));
        s.detailsLabel.text = [NSString stringWithFormat:
            @"安装包：%@   解压后：%@\n可用空间：%@   架构：%@\n目标位置：/var/jb/Applications/%@",
            rwFormatBytes(zipSize),
            rwFormatBytes(unpackedSize),
            rwFormatBytes(diskFree),
            archStr,
            [result[@"app_dir"] description]];

        s.badgeLabel.hidden = NO;
        if (isProt) {
            s.badgeLabel.text = @"受保护的系统越狱组件，禁止覆盖";
            s.badgeLabel.textColor = [UIColor systemRedColor];
            s.primaryButton.enabled = NO;
            return;
        }
        if (!hasSpace) {
            s.badgeLabel.text = @"/private/var 可用空间不足，请先清理旧应用或 .ipa";
            s.badgeLabel.textColor = [UIColor systemRedColor];
            s.primaryButton.enabled = NO;
            return;
        }

        if (isEnc) {
            s.fpdecRow.hidden = NO;
            s.badgeLabel.text = @"检测到 FairPlay 加密 (cryptid=1)：未砸壳包";
            s.badgeLabel.textColor = [UIColor systemOrangeColor];
        } else if (exists) {
            s.badgeLabel.text = @"已安装同名应用 · 将覆盖更新";
            s.badgeLabel.textColor = [UIColor systemBlueColor];
        } else {
            s.badgeLabel.text = @"已砸壳 · 准备就绪（免证书自签）";
            s.badgeLabel.textColor = [UIColor systemGreenColor];
        }

        UIButtonConfiguration *cfg = [s.primaryButton.configuration copy];
        cfg.title = exists ? @"更新安装" : @"立即安装";
        s.primaryButton.configuration = cfg;
        s.primaryButton.enabled = YES;
    }];
}

- (void)presentationControllerDidDismiss:(UIPresentationController *)presentationController {
    (void)presentationController;
    BOOL done = self.installSucceeded;
    [self cleanupTempFilesAndScope];
    if (self.onDidFinishInstall) {
        void (^cb)(BOOL) = self.onDidFinishInstall;
        self.onDidFinishInstall = nil;
        cb(done);
    }
}

- (void)onCancelTap {
    if (self.installing) return;
    BOOL done = self.installSucceeded;
    [self cleanupTempFilesAndScope];
    void (^cb)(BOOL) = self.onDidFinishInstall;
    self.onDidFinishInstall = nil;
    [self dismissViewControllerAnimated:YES completion:^{
        if (cb) {
            cb(done);
        }
    }];
}

- (void)onPrimaryTap {
    if (self.installSucceeded) {
        NSString *bid = self.installedBundleID;
        [self cleanupTempFilesAndScope];
        void (^cb)(BOOL) = self.onDidFinishInstall;
        self.onDidFinishInstall = nil;
        [self dismissViewControllerAnimated:YES completion:^{
            if (cb) {
                cb(YES);
            }
            if (bid.length > 0) {
                rwOpenBundleID(bid);
            }
        }];
        return;
    }

    if (self.installing) return;
    self.installing = YES;
    self.isModalInPresentation = YES;
    self.cancelButton.enabled = NO;
    self.primaryButton.enabled = NO;
    self.fpdecSwitch.enabled = NO;
    self.deleteSourceSwitch.enabled = NO;

    self.progressBar.hidden = NO;
    self.progressBar.progress = 0.03f;
    self.statusLabel.hidden = NO;
    self.statusLabel.textColor = [UIColor secondaryLabelColor];
    self.statusLabel.text = @"正在启动安装助手...";

    NSMutableArray<NSString *> *args = [NSMutableArray arrayWithObjects:@"install", self.ipaPath, nil];
    if (!self.fpdecRow.hidden && self.fpdecSwitch.on) {
        [args addObject:@"--try-fpdec"];
    }
    if (self.canDeleteSource && self.deleteSourceSwitch.on) {
        [args addObject:@"--delete-source"];
    }

    __weak typeof(self) weakSelf = self;
    [RWHelperRunner runWithArguments:args
                          onProgress:^(int pct, NSString *message) {
        __strong typeof(weakSelf) s = weakSelf;
        if (s == nil) return;
        [s.progressBar setProgress:(float)pct / 100.0f animated:YES];
        s.statusLabel.text = [NSString stringWithFormat:@"%@ (%d%%)", message, pct];
    }
                          completion:^(BOOL ok, NSDictionary *result, NSString *errCode, NSString *errMsg) {
        __strong typeof(weakSelf) s = weakSelf;
        if (s == nil) return;
        s.installing = NO;
        s.isModalInPresentation = NO;
        s.cancelButton.enabled = YES;

        if (ok) {
            s.installSucceeded = YES;
            s.installedBundleID = [result[@"bundle_id"] description] ?: s.inspectResult[@"bundle_id"];
            [s.progressBar setProgress:1.0f animated:YES];
            s.statusLabel.text = @"安装完成，已添加到桌面";
            s.statusLabel.textColor = [UIColor systemGreenColor];

            UIButtonConfiguration *cCfg = [s.cancelButton.configuration copy];
            cCfg.title = @"完成";
            s.cancelButton.configuration = cCfg;

            UIButtonConfiguration *pCfg = [s.primaryButton.configuration copy];
            pCfg.title = @"打开应用";
            pCfg.baseBackgroundColor = [UIColor systemGreenColor];
            s.primaryButton.configuration = pCfg;
            s.primaryButton.enabled = (s.installedBundleID.length > 0);
        } else {
            s.statusLabel.text = [NSString stringWithFormat:@"安装失败 (%@): %@",
                errCode ?: @"ERR", errMsg ?: @"未知错误"];
            s.statusLabel.textColor = [UIColor systemRedColor];

            UIButtonConfiguration *cCfg = [s.cancelButton.configuration copy];
            cCfg.title = @"关闭";
            s.cancelButton.configuration = cCfg;

            UIButtonConfiguration *pCfg = [s.primaryButton.configuration copy];
            pCfg.title = @"重试";
            s.primaryButton.configuration = pCfg;
            s.primaryButton.enabled = YES;
            s.fpdecSwitch.enabled = YES;
            s.deleteSourceSwitch.enabled = YES;
        }
    }];
}

@end

/* ---- Custom Installed App Cell ---- */

@interface RWInstalledAppCell : UITableViewCell
@property (nonatomic, strong) UILabel *nameLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, strong) UILabel *sizeLabel;
@end

@implementation RWInstalledAppCell

- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(NSString *)reuseIdentifier {
    self = [super initWithStyle:style reuseIdentifier:reuseIdentifier];
    if (self != nil) {
        self.nameLabel = [[UILabel alloc] init];
        self.nameLabel.translatesAutoresizingMaskIntoConstraints = NO;
        self.nameLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightSemibold];

        self.detailLabel = [[UILabel alloc] init];
        self.detailLabel.translatesAutoresizingMaskIntoConstraints = NO;
        self.detailLabel.font = [UIFont systemFontOfSize:12.5];
        self.detailLabel.textColor = [UIColor secondaryLabelColor];

        self.sizeLabel = [[UILabel alloc] init];
        self.sizeLabel.translatesAutoresizingMaskIntoConstraints = NO;
        self.sizeLabel.font = [UIFont monospacedDigitSystemFontOfSize:12.5 weight:UIFontWeightMedium];
        self.sizeLabel.textColor = [UIColor tertiaryLabelColor];
        [self.sizeLabel setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        [self.contentView addSubview:self.nameLabel];
        [self.contentView addSubview:self.detailLabel];
        [self.contentView addSubview:self.sizeLabel];

        [NSLayoutConstraint activateConstraints:@[
            [self.nameLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:10.0],
            [self.nameLabel.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16.0],
            [self.nameLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.sizeLabel.leadingAnchor constant:-10.0],

            [self.detailLabel.topAnchor constraintEqualToAnchor:self.nameLabel.bottomAnchor constant:3.0],
            [self.detailLabel.leadingAnchor constraintEqualToAnchor:self.nameLabel.leadingAnchor],
            [self.detailLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.sizeLabel.leadingAnchor constant:-10.0],
            [self.detailLabel.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-10.0],

            [self.sizeLabel.centerYAnchor constraintEqualToAnchor:self.contentView.centerYAnchor],
            [self.sizeLabel.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16.0],
        ]];
    }
    return self;
}

@end

/* ---- Main View Controller ---- */

@interface RWMainViewController : UITableViewController <UIDocumentPickerDelegate>
@property (nonatomic, strong) NSArray<NSDictionary *> *apps;
@property (nonatomic, assign) uint64_t diskFree;
@property (nonatomic, assign) uint64_t diskTotal;
@property (nonatomic, strong) UILabel *storageLabel;
@property (nonatomic, strong) UIProgressView *storageBar;
@property (nonatomic, strong) NSMutableArray<NSURL *> *pendingURLs;
@end

@implementation RWMainViewController

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self != nil) {
        _apps = @[];
        _pendingURLs = [NSMutableArray array];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"IPA 安装器";
    self.navigationController.navigationBar.prefersLargeTitles = YES;

    [self.tableView registerClass:[RWInstalledAppCell class] forCellReuseIdentifier:@"AppCell"];
    [self.tableView registerClass:[UITableViewCell class] forCellReuseIdentifier:@"TipCell"];

    UIRefreshControl *rc = [[UIRefreshControl alloc] init];
    [rc addTarget:self action:@selector(reloadInstalledApps) forControlEvents:UIControlEventValueChanged];
    self.refreshControl = rc;

    [self buildTableHeader];
    [self reloadInstalledApps];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [self drainPendingURLIfIdle];
}

- (void)buildTableHeader {
    UIView *hdr = [[UIView alloc] initWithFrame:CGRectMake(0.0, 0.0, 320.0, 148.0)];

    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor secondarySystemGroupedBackgroundColor];
    card.layer.cornerRadius = 14.0;

    self.storageLabel = [[UILabel alloc] init];
    self.storageLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.storageLabel.font = [UIFont monospacedDigitSystemFontOfSize:13.0 weight:UIFontWeightMedium];
    self.storageLabel.textColor = [UIColor secondaryLabelColor];
    self.storageLabel.text = @"/private/var 可用空间：读取中...";

    self.storageBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    self.storageBar.translatesAutoresizingMaskIntoConstraints = NO;

    UIButtonConfiguration *pickCfg = [UIButtonConfiguration filledButtonConfiguration];
    pickCfg.title = @"选择 IPA 文件安装";
    pickCfg.image = [UIImage systemImageNamed:@"plus.app.fill"];
    pickCfg.imagePadding = 8.0;
    pickCfg.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    UIButton *pickBtn = [UIButton buttonWithConfiguration:pickCfg primaryAction:nil];
    pickBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [pickBtn addTarget:self action:@selector(onPickIPATapped) forControlEvents:UIControlEventTouchUpInside];

    [card addSubview:self.storageLabel];
    [card addSubview:self.storageBar];
    [card addSubview:pickBtn];
    [hdr addSubview:card];

    [NSLayoutConstraint activateConstraints:@[
        [card.topAnchor constraintEqualToAnchor:hdr.topAnchor constant:8.0],
        [card.leadingAnchor constraintEqualToAnchor:hdr.leadingAnchor constant:20.0],
        [card.trailingAnchor constraintEqualToAnchor:hdr.trailingAnchor constant:-20.0],
        [card.bottomAnchor constraintEqualToAnchor:hdr.bottomAnchor constant:-6.0],

        [self.storageLabel.topAnchor constraintEqualToAnchor:card.topAnchor constant:14.0],
        [self.storageLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14.0],
        [self.storageLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],

        [self.storageBar.topAnchor constraintEqualToAnchor:self.storageLabel.bottomAnchor constant:8.0],
        [self.storageBar.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14.0],
        [self.storageBar.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],

        [pickBtn.topAnchor constraintEqualToAnchor:self.storageBar.bottomAnchor constant:14.0],
        [pickBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14.0],
        [pickBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],
        [pickBtn.heightAnchor constraintEqualToConstant:48.0],
        [pickBtn.bottomAnchor constraintLessThanOrEqualToAnchor:card.bottomAnchor constant:-12.0],
    ]];

    self.tableView.tableHeaderView = hdr;
}

- (void)reloadInstalledApps {
    __weak typeof(self) weakSelf = self;
    [RWHelperRunner runWithArguments:@[@"list"]
                          onProgress:nil
                          completion:^(BOOL ok, NSDictionary *result, NSString *errCode, NSString *errMsg) {
        __strong typeof(weakSelf) s = weakSelf;
        if (s == nil) return;
        [s.refreshControl endRefreshing];
        if (!ok || result == nil) {
            s.storageLabel.text = [NSString stringWithFormat:@"状态读取失败 (%@: %@)",
                errCode ?: @"ERR", errMsg ?: @""];
            return;
        }
        s.diskFree = [result[@"disk_free"] unsignedLongLongValue];
        s.diskTotal = [result[@"disk_total"] unsignedLongLongValue];
        uint64_t used = (s.diskTotal >= s.diskFree) ? (s.diskTotal - s.diskFree) : 0ULL;
        float ratio = (s.diskTotal > 0ULL) ? (float)((double)used / (double)s.diskTotal) : 0.0f;
        s.storageBar.progress = ratio;
        s.storageBar.progressTintColor = (s.diskFree < 512ULL * 1024ULL * 1024ULL)
            ? [UIColor systemOrangeColor] : [UIColor systemBlueColor];
        s.storageLabel.text = [NSString stringWithFormat:@"/private/var 可用 %@ / 共 %@",
            rwFormatBytes(s.diskFree), rwFormatBytes(s.diskTotal)];

        NSArray *list = [result[@"apps"] isKindOfClass:[NSArray class]] ? result[@"apps"] : @[];
        s.apps = [list sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
            NSString *na = [a[@"display_name"] description] ?: @"";
            NSString *nb = [b[@"display_name"] description] ?: @"";
            return [na localizedCaseInsensitiveCompare:nb];
        }];
        [s.tableView reloadData];
    }];
}

- (void)onPickIPATapped {
    NSMutableArray<UTType *> *types = [NSMutableArray array];
    UTType *ipaType = [UTType typeWithFilenameExtension:@"ipa"];
    if (ipaType != nil) [types addObject:ipaType];
    [types addObject:UTTypeData];
    [types addObject:UTTypeItem];

    UIDocumentPickerViewController *picker =
        [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:NO];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (url == nil) return;

    [self.pendingURLs addObject:url];
    id<UIViewControllerTransitionCoordinator> tc = controller.transitionCoordinator;
    if (tc != nil) {
        __weak typeof(self) weakSelf = self;
        [tc animateAlongsideTransition:nil completion:^(__unused id<UIViewControllerTransitionCoordinatorContext> ctx) {
            [weakSelf drainPendingURLIfIdle];
        }];
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self drainPendingURLIfIdle];
        });
    }
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    (void)controller;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self drainPendingURLIfIdle];
    });
}

- (void)enqueueIncomingIPAURL:(NSURL *)url {
    if (url == nil) return;
    [self.pendingURLs addObject:url];
    [self drainPendingURLIfIdle];
}

- (void)drainPendingURLIfIdle {
    if (self.pendingURLs.count == 0) return;
    if (self.presentedViewController != nil || self.view.window == nil) return;

    NSURL *url = self.pendingURLs.firstObject;
    [self.pendingURLs removeObjectAtIndex:0];

    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSURL *scopedHandle = scoped ? url : nil;
    NSString *directPath = url.isFileURL ? url.path : nil;

    if (directPath.length > 0 && access([directPath fileSystemRepresentation], R_OK) == 0) {
        [self presentInstallSheetWithPath:directPath
                          tempCleanupPath:nil
                        securityScopedURL:scopedHandle
                          canDeleteSource:YES];
        return;
    }

    /* Fallback for FileProvider / sandboxed external URLs: coordinate copy to /private/var/tmp */
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *coordErr = nil;
        __block NSString *copiedPath = nil;
        __block NSError *copyErr = nil;
        NSFileCoordinator *coord = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        [coord coordinateReadingItemAtURL:url
                                  options:NSFileCoordinatorReadingWithoutChanges
                                    error:&coordErr
                               byAccessor:^(NSURL *newURL) {
            NSString *dst = [NSString stringWithFormat:@"/private/var/tmp/rw_ipainst_in_%d_%u.ipa",
                (int)getpid(), arc4random()];
            if ([[NSFileManager defaultManager] copyItemAtURL:newURL toURL:[NSURL fileURLWithPath:dst] error:&copyErr]) {
                copiedPath = dst;
            }
        }];

        dispatch_async(dispatch_get_main_queue(), ^{
            if (copiedPath.length > 0) {
                [self presentInstallSheetWithPath:copiedPath
                                  tempCleanupPath:copiedPath
                                securityScopedURL:scopedHandle
                                  canDeleteSource:NO];
            } else {
                if (scopedHandle != nil) [scopedHandle stopAccessingSecurityScopedResource];
                NSString *reason = copyErr.localizedDescription ?: coordErr.localizedDescription ?: @"无法访问选中的文件";
                UIAlertController *al = [UIAlertController alertControllerWithTitle:@"无法读取 IPA"
                                                                            message:reason
                                                                     preferredStyle:UIAlertControllerStyleAlert];
                [al addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
                [self presentViewController:al animated:YES completion:nil];
                [self drainPendingURLIfIdle];
            }
        });
    });
}

- (void)presentInstallSheetWithPath:(NSString *)ipaPath
                    tempCleanupPath:(NSString *)tempPath
                  securityScopedURL:(NSURL *)scopedURL
                    canDeleteSource:(BOOL)canDelete {
    RWInstallSheetViewController *sheet = [[RWInstallSheetViewController alloc] init];
    sheet.ipaPath = ipaPath;
    sheet.tempCleanupPath = tempPath;
    sheet.securityScopedURL = scopedURL;
    sheet.canDeleteSource = canDelete;
    __weak typeof(self) weakSelf = self;
    sheet.onDidFinishInstall = ^(BOOL installed) {
        __strong typeof(weakSelf) s = weakSelf;
        if (s == nil) return;
        if (installed) {
            [s reloadInstalledApps];
        }
        [s drainPendingURLIfIdle];
    };
    [self presentViewController:sheet animated:YES completion:nil];
}

/* ---- UITableViewDataSource & Delegate ---- */

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void)tableView;
    return 2;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    if (section == 0) {
        return (self.apps.count > 0) ? (NSInteger)self.apps.count : 1;
    }
    return 1;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void)tableView;
    if (section == 0) return @"已安装应用 (/var/jb/Applications)";
    return @"快捷安装说明";
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    if (indexPath.section == 0) {
        if (self.apps.count == 0) {
            UITableViewCell *empty = [tableView dequeueReusableCellWithIdentifier:@"TipCell" forIndexPath:indexPath];
            UIListContentConfiguration *cfg = [empty defaultContentConfiguration];
            cfg.text = @"暂无通过 IPA 安装的第三方应用";
            cfg.textProperties.color = [UIColor secondaryLabelColor];
            empty.contentConfiguration = cfg;
            empty.selectionStyle = UITableViewCellSelectionStyleNone;
            return empty;
        }
        NSDictionary *app = self.apps[(NSUInteger)indexPath.row];
        RWInstalledAppCell *cell = [tableView dequeueReusableCellWithIdentifier:@"AppCell" forIndexPath:indexPath];
        NSString *name = [app[@"display_name"] description] ?: @"";
        NSString *ver = [app[@"version"] description] ?: @"";
        NSString *bid = [app[@"bundle_id"] description] ?: @"";
        uint64_t sz = [app[@"size_bytes"] unsignedLongLongValue];
        BOOL isProt = [app[@"is_protected"] boolValue];

        cell.nameLabel.text = isProt ? [NSString stringWithFormat:@"%@ (系统越狱)", name] : name;
        cell.detailLabel.text = [NSString stringWithFormat:@"%@%@%@",
            ver.length ? [NSString stringWithFormat:@"v%@", ver] : @"",
            (ver.length && bid.length) ? @" · " : @"",
            bid];
        cell.sizeLabel.text = rwFormatBytes(sz);
        return cell;
    }

    UITableViewCell *tip = [tableView dequeueReusableCellWithIdentifier:@"TipCell" forIndexPath:indexPath];
    UIListContentConfiguration *cfg = [tip defaultContentConfiguration];
    cfg.text = @"在 Safari 下载或在「文件」App 中直接点击任意 .ipa 文件，即可直接唤起安装界面。请优先使用已砸壳包，并注意 /private/var 剩余容量（共 5.5 GiB）。";
    cfg.textProperties.numberOfLines = 0;
    cfg.textProperties.font = [UIFont systemFontOfSize:13.0];
    cfg.textProperties.color = [UIColor secondaryLabelColor];
    tip.contentConfiguration = cfg;
    tip.selectionStyle = UITableViewCellSelectionStyleNone;
    return tip;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section != 0 || self.apps.count == 0) return;

    NSDictionary *app = self.apps[(NSUInteger)indexPath.row];
    NSString *bid = [app[@"bundle_id"] description] ?: @"";
    if (bid.length > 0) {
        rwOpenBundleID(bid);
    }
}

- (UISwipeActionsConfiguration *)tableView:(UITableView *)tableView
trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    (void)tableView;
    if (indexPath.section != 0 || self.apps.count == 0) return nil;

    NSDictionary *app = self.apps[(NSUInteger)indexPath.row];
    NSString *appDir = [app[@"app_dir"] description] ?: @"";
    NSString *name = [app[@"display_name"] description] ?: appDir;
    BOOL isProt = [app[@"is_protected"] boolValue];
    if (isProt || appDir.length == 0) return nil;

    __weak typeof(self) weakSelf = self;
    UIContextualAction *delAct = [UIContextualAction
        contextualActionWithStyle:UIContextualActionStyleDestructive
                            title:@"卸载"
                          handler:^(__unused UIContextualAction *action, __unused UIView *sourceView, void (^completionHandler)(BOOL)) {
        [weakSelf confirmUninstallAppDir:appDir displayName:name];
        completionHandler(YES);
    }];

    UIContextualAction *resignAct = [UIContextualAction
        contextualActionWithStyle:UIContextualActionStyleNormal
                            title:@"重签"
                          handler:^(__unused UIContextualAction *action, __unused UIView *sourceView, void (^completionHandler)(BOOL)) {
        [weakSelf runResignAppDir:appDir displayName:name];
        completionHandler(YES);
    }];
    resignAct.backgroundColor = [UIColor systemOrangeColor];

    return [UISwipeActionsConfiguration configurationWithActions:@[delAct, resignAct]];
}

- (void)confirmUninstallAppDir:(NSString *)appDir displayName:(NSString *)displayName {
    UIAlertController *al = [UIAlertController
        alertControllerWithTitle:[NSString stringWithFormat:@"卸载「%@」？", displayName]
                         message:[NSString stringWithFormat:@"将从 /var/jb/Applications 删除 %@ 并注销桌面图标。", appDir]
                  preferredStyle:UIAlertControllerStyleAlert];
    [al addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [al addAction:[UIAlertAction actionWithTitle:@"卸载" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *act) {
        [RWHelperRunner runWithArguments:@[@"uninstall", appDir]
                              onProgress:nil
                              completion:^(BOOL ok, __unused NSDictionary *res, NSString *code, NSString *msg) {
            if (ok) {
                [self reloadInstalledApps];
            } else {
                UIAlertController *err = [UIAlertController alertControllerWithTitle:@"卸载失败"
                                                                             message:[NSString stringWithFormat:@"%@: %@", code ?: @"", msg ?: @""]
                                                                      preferredStyle:UIAlertControllerStyleAlert];
                [err addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
                [self presentViewController:err animated:YES completion:nil];
            }
        }];
    }]];
    [self presentViewController:al animated:YES completion:nil];
}

- (void)runResignAppDir:(NSString *)appDir displayName:(NSString *)displayName {
    [RWHelperRunner runWithArguments:@[@"resign", appDir]
                          onProgress:nil
                          completion:^(BOOL ok, __unused NSDictionary *res, NSString *code, NSString *msg) {
        UIAlertController *al = [UIAlertController
            alertControllerWithTitle:ok ? @"重签完成" : @"重签失败"
                             message:ok ? [NSString stringWithFormat:@"已重新自签「%@」", displayName]
                                        : [NSString stringWithFormat:@"%@: %@", code ?: @"", msg ?: @""]
                      preferredStyle:UIAlertControllerStyleAlert];
        [al addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:al animated:YES completion:nil];
    }];
}

@end

/* ---- Scene & App Delegates ---- */

@interface RedwoodIPASceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) RWMainViewController *mainVC;
@end

@implementation RedwoodIPASceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions {
    (void)session;
    if (![scene isKindOfClass:[UIWindowScene class]]) return;

    UIWindowScene *windowScene = (UIWindowScene *)scene;
    self.window = [[UIWindow alloc] initWithWindowScene:windowScene];
    self.mainVC = [[RWMainViewController alloc] init];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:self.mainVC];
    self.window.rootViewController = nav;
    [self.window makeKeyAndVisible];

    for (UIOpenURLContext *ctx in connectionOptions.URLContexts) {
        if (ctx.URL != nil) {
            [self.mainVC enqueueIncomingIPAURL:ctx.URL];
        }
    }
}

- (void)scene:(UIScene *)scene openURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts {
    (void)scene;
    for (UIOpenURLContext *ctx in URLContexts) {
        if (ctx.URL != nil) {
            [self.mainVC enqueueIncomingIPAURL:ctx.URL];
        }
    }
}

@end

@interface RedwoodIPAAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation RedwoodIPAAppDelegate

- (UISceneConfiguration *)application:(UIApplication *)application
configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession
                              options:(UISceneConnectionOptions *)options {
    (void)application;
    (void)options;
    return [[UISceneConfiguration alloc] initWithName:@"Default Configuration"
                                          sessionRole:connectingSceneSession.role];
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([RedwoodIPAAppDelegate class]));
    }
}
