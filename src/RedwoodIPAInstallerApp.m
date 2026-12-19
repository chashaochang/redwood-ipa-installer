/*
 * RedwoodIPAInstallerApp.m -- Native iOS 26.6.2 (NX789J / HakIOS) IPA Installer App.
 *
 * Features:
 *   - Registers as Owner for .ipa (com.apple.itunes.ipa) and rwipainst:// URLs:
 *     tapping an .ipa opens a HarmonyOS / Android-style full-screen installer directly.
 *   - In-app file picker (UIDocumentPickerViewController) to choose local .ipa files.
 *   - Installed apps list under /var/jb/Applications with Open / Resign / Uninstall.
 *   - Spawns bundled setuid-root rw-ipainst-helper via posix_spawn() (zero system
 *     private-framework static linkage, zero idle timers/polling, zero shell execution).
 */
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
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

static NSURL *rwResolveIncomingURL(NSURL *rawURL) {
    if (rawURL == nil) return nil;
    if (rawURL.isFileURL) return rawURL;
    NSString *scheme = rawURL.scheme.lowercaseString;
    if ([scheme isEqualToString:@"rwipainst"]) {
        NSURLComponents *comp = [NSURLComponents componentsWithURL:rawURL resolvingAgainstBaseURL:NO];
        for (NSURLQueryItem *item in comp.queryItems) {
            if ([item.name isEqualToString:@"path"] && item.value.length > 0) {
                return [NSURL fileURLWithPath:item.value];
            }
        }
    }
    return rawURL;
}

static void rwOpenBundleID(NSString *bundleID) {
    if (bundleID.length == 0) return;

    /* Dynamic runtime lookup only -- zero private framework static linkage */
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

static void rwSuspendApp(void) {
    UIApplication *app = [UIApplication sharedApplication];
    SEL sSuspend = sel_registerName("suspend");
    if ([app respondsToSelector:sSuspend]) {
        ((void (*)(id, SEL))objc_msgSend)(app, sSuspend);
    }
}

static NSString *rwExtractSourceBundleID(NSURL *rawURL, UISceneOpenURLOptions *options) {
    NSString *selfBID = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.redwood.RedwoodIPAInstaller";
    NSString *src = options.sourceApplication;
    if (src.length == 0 && rawURL != nil && [rawURL.scheme.lowercaseString isEqualToString:@"rwipainst"]) {
        NSURLComponents *comp = [NSURLComponents componentsWithURL:rawURL resolvingAgainstBaseURL:NO];
        for (NSURLQueryItem *item in comp.queryItems) {
            if ([item.name isEqualToString:@"source"] && item.value.length > 0) {
                src = item.value;
                break;
            }
        }
    }
    if (src.length == 0 || [src isEqualToString:selfBID]) {
        return nil;
    }
    return src;
}

static UIButtonConfiguration *rwApplySemiboldTitleFont(UIButtonConfiguration *cfg, CGFloat size) {
    cfg.titleTextAttributesTransformer = ^NSDictionary<NSAttributedStringKey, id> *(NSDictionary<NSAttributedStringKey, id> *incoming) {
        NSMutableDictionary<NSAttributedStringKey, id> *out = [incoming mutableCopy] ?: [NSMutableDictionary dictionary];
        out[NSFontAttributeName] = [UIFont systemFontOfSize:size weight:UIFontWeightSemibold];
        return out;
    };
    return cfg;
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
                        [NSString stringWithFormat:@"缺少安装助手组件: %@", helper]);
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
            errMsg = [NSString stringWithFormat:@"安装助手异常退出 (status=%d)", status];
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            if (completionBlock) {
                completionBlock(ok, parsedResult, errCode, errMsg);
            }
        });
    });
}

@end

/* ---- HarmonyOS / Android-Style Full-Screen Package Installer ---- */

@interface RWFullScreenInstallerViewController : UIViewController
@property (nonatomic, strong) NSURL *incomingURL;
@property (nonatomic, copy) NSString *ipaPath;
@property (nonatomic, copy) NSString *tempCleanupPath;
@property (nonatomic, strong) NSURL *securityScopedURL;
@property (nonatomic, assign) BOOL canDeleteSource;
@property (nonatomic, assign) BOOL standaloneMode;
@property (nonatomic, copy) NSString *sourceBundleID;
@property (nonatomic, assign) BOOL shouldResetOnBackground;
@property (nonatomic, copy) void (^onDidFinishInstall)(BOOL installed);

/* Top bar */
@property (nonatomic, strong) UILabel *topTitleLabel;
@property (nonatomic, strong) UIButton *topInfoButton;

/* Hero */
@property (nonatomic, strong) UIImageView *iconView;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *subtitleLabel;
@property (nonatomic, strong) UIView *statusPillView;
@property (nonatomic, strong) UIActivityIndicatorView *pillSpinner;
@property (nonatomic, strong) UIImageView *pillIconView;
@property (nonatomic, strong) UILabel *pillLabel;

/* Pre-install state */
@property (nonatomic, strong) UIStackView *preInstallGroup;
@property (nonatomic, strong) UILabel *promptLabel;
@property (nonatomic, strong) UIView *optionsCard;
@property (nonatomic, strong) UIView *deleteRow;
@property (nonatomic, strong) UISwitch *deleteSourceSwitch;
@property (nonatomic, strong) UIView *rowSeparator;
@property (nonatomic, strong) UIView *fpdecRow;
@property (nonatomic, strong) UISwitch *fpdecSwitch;
@property (nonatomic, strong) UIView *detailsCard;
@property (nonatomic, strong) UIStackView *detailsStack;

/* Installing progress state */
@property (nonatomic, strong) UIStackView *progressGroup;
@property (nonatomic, strong) UILabel *percentLabel;
@property (nonatomic, strong) UIView *progressTrack;
@property (nonatomic, strong) UIView *progressFill;
@property (nonatomic, strong) NSLayoutConstraint *progressWidthConstraint;
@property (nonatomic, strong) UILabel *stageLabel;

/* Result state */
@property (nonatomic, strong) UIStackView *resultGroup;
@property (nonatomic, strong) UIImageView *resultIconView;
@property (nonatomic, strong) UILabel *resultTitleLabel;
@property (nonatomic, strong) UILabel *resultSubtitleLabel;

/* Bottom dual capsule action bar */
@property (nonatomic, strong) UIButton *cancelButton;
@property (nonatomic, strong) UIButton *primaryButton;

@property (nonatomic, copy) NSString *tempIconPath;
@property (nonatomic, strong) NSDictionary *inspectResult;
@property (nonatomic, copy) NSString *installedBundleID;
@property (nonatomic, assign) BOOL detailsVisible;
@property (nonatomic, assign) BOOL installing;
@property (nonatomic, assign) BOOL installSucceeded;
@end

@implementation RWFullScreenInstallerViewController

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
    self.modalInPresentation = YES;
    [self buildUI];
    if (self.ipaPath.length > 0) {
        [self startInspect];
    } else if (self.incomingURL != nil) {
        [self resolveIncomingURLAndInspect];
    } else {
        self.titleLabel.text = @"无法安装此应用";
        self.subtitleLabel.text = @"未收到安装包路径";
        [self showBlockedResultWithPill:@"缺少安装包"
                                title:@"无法读取安装包"
                             subtitle:@"未能找到要安装的 .ipa 文件。"];
    }
}

- (void)resolveIncomingURLAndInspect {
    NSURL *url = self.incomingURL;
    self.incomingURL = nil;
    if (url == nil) return;

    BOOL scoped = [url startAccessingSecurityScopedResource];
    if (scoped) {
        self.securityScopedURL = url;
    }
    NSString *directPath = url.isFileURL ? url.path : nil;
    if (directPath.length > 0 && access([directPath fileSystemRepresentation], R_OK) == 0) {
        self.ipaPath = directPath;
        self.canDeleteSource = YES;
        self.titleLabel.text = [[directPath lastPathComponent] stringByDeletingPathExtension] ?: @"正在读取应用";
        [self startInspect];
        return;
    }

    self.titleLabel.text = [[url lastPathComponent] stringByDeletingPathExtension] ?: @"正在读取应用";
    self.subtitleLabel.text = @"正在读取安装包文件...";

    __weak typeof(self) weakSelf = self;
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
            __strong typeof(weakSelf) s = weakSelf;
            if (s == nil) {
                if (copiedPath.length > 0) {
                    [[NSFileManager defaultManager] removeItemAtPath:copiedPath error:nil];
                }
                return;
            }
            if (copiedPath.length > 0) {
                s.ipaPath = copiedPath;
                s.tempCleanupPath = copiedPath;
                s.canDeleteSource = NO;
                [s startInspect];
            } else {
                [s cleanupTempFilesAndScope];
                NSString *reason = copyErr.localizedDescription ?: coordErr.localizedDescription ?: @"无法访问选中的文件";
                s.titleLabel.text = @"无法安装此应用";
                s.subtitleLabel.text = [url lastPathComponent] ?: @"安装包不可读";
                [s showBlockedResultWithPill:@"无法读取文件"
                                       title:@"无法读取安装包"
                                    subtitle:reason];
            }
        });
    });
}

- (UIView *)makeSwitchRowWithTitle:(NSString *)title switchOut:(UISwitch * __strong *)swOut {
    UIView *row = [[UIView alloc] init];
    row.translatesAutoresizingMaskIntoConstraints = NO;

    UILabel *lbl = [[UILabel alloc] init];
    lbl.translatesAutoresizingMaskIntoConstraints = NO;
    lbl.text = title;
    lbl.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightRegular];
    lbl.textColor = [UIColor labelColor];
    lbl.numberOfLines = 2;

    UISwitch *sw = [[UISwitch alloc] init];
    sw.translatesAutoresizingMaskIntoConstraints = NO;
    *swOut = sw;

    [row addSubview:lbl];
    [row addSubview:sw];
    [NSLayoutConstraint activateConstraints:@[
        [lbl.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:16.0],
        [lbl.trailingAnchor constraintLessThanOrEqualToAnchor:sw.leadingAnchor constant:-12.0],
        [lbl.topAnchor constraintGreaterThanOrEqualToAnchor:row.topAnchor constant:10.0],
        [lbl.bottomAnchor constraintLessThanOrEqualToAnchor:row.bottomAnchor constant:-10.0],
        [lbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [sw.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-16.0],
        [sw.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [row.heightAnchor constraintGreaterThanOrEqualToConstant:52.0],
    ]];
    return row;
}

- (UIView *)makeDetailRowWithKey:(NSString *)key value:(NSString *)value {
    UIView *row = [[UIView alloc] init];
    row.translatesAutoresizingMaskIntoConstraints = NO;

    UILabel *kLbl = [[UILabel alloc] init];
    kLbl.translatesAutoresizingMaskIntoConstraints = NO;
    kLbl.text = key;
    kLbl.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightRegular];
    kLbl.textColor = [UIColor secondaryLabelColor];
    [kLbl setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [kLbl setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

    UILabel *vLbl = [[UILabel alloc] init];
    vLbl.translatesAutoresizingMaskIntoConstraints = NO;
    vLbl.text = value;
    vLbl.font = [UIFont monospacedDigitSystemFontOfSize:13.5 weight:UIFontWeightMedium];
    vLbl.textColor = [UIColor labelColor];
    vLbl.textAlignment = NSTextAlignmentRight;
    vLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;

    [row addSubview:kLbl];
    [row addSubview:vLbl];
    [NSLayoutConstraint activateConstraints:@[
        [kLbl.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:16.0],
        [kLbl.topAnchor constraintEqualToAnchor:row.topAnchor constant:7.0],
        [kLbl.bottomAnchor constraintEqualToAnchor:row.bottomAnchor constant:-7.0],

        [vLbl.leadingAnchor constraintGreaterThanOrEqualToAnchor:kLbl.trailingAnchor constant:12.0],
        [vLbl.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-16.0],
        [vLbl.centerYAnchor constraintEqualToAnchor:kLbl.centerYAnchor],
    ]];
    return row;
}

- (void)setStatusPillIcon:(NSString *)symbolName color:(UIColor *)color text:(NSString *)text spinning:(BOOL)spinning {
    self.pillLabel.text = text;
    if (spinning) {
        self.pillIconView.hidden = YES;
        self.pillSpinner.hidden = NO;
        [self.pillSpinner startAnimating];
        self.pillLabel.textColor = [UIColor secondaryLabelColor];
        self.statusPillView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    } else {
        [self.pillSpinner stopAnimating];
        self.pillSpinner.hidden = YES;
        self.pillIconView.hidden = NO;
        UIImageSymbolConfiguration *symCfg = [UIImageSymbolConfiguration configurationWithPointSize:14.0 weight:UIFontWeightSemibold];
        self.pillIconView.image = [UIImage systemImageNamed:symbolName withConfiguration:symCfg];
        self.pillIconView.tintColor = color;
        self.pillLabel.textColor = color;
        self.statusPillView.backgroundColor = [color colorWithAlphaComponent:0.12];
    }
}

- (void)updateProgressFraction:(float)fraction {
    float clamped = (fraction < 0.02f) ? 0.02f : ((fraction > 1.0f) ? 1.0f : fraction);
    if (self.progressWidthConstraint != nil) {
        self.progressWidthConstraint.active = NO;
    }
    self.progressWidthConstraint = [self.progressFill.widthAnchor constraintEqualToAnchor:self.progressTrack.widthAnchor
                                                                              multiplier:(CGFloat)clamped];
    self.progressWidthConstraint.active = YES;
    [UIView animateWithDuration:0.20 animations:^{
        [self.progressTrack layoutIfNeeded];
    }];
}

- (void)setStagePreInstall {
    self.preInstallGroup.hidden = NO;
    self.progressGroup.hidden = YES;
    self.resultGroup.hidden = YES;
}

- (void)setStageInstalling {
    self.preInstallGroup.hidden = YES;
    self.progressGroup.hidden = NO;
    self.resultGroup.hidden = YES;
}

- (void)setStageResult {
    self.preInstallGroup.hidden = YES;
    self.progressGroup.hidden = YES;
    self.resultGroup.hidden = NO;
}

- (void)buildUI {
    /* 1. Minimal Top Bar (no redundant top-left close button) */
    UIView *topBar = [[UIView alloc] init];
    topBar.translatesAutoresizingMaskIntoConstraints = NO;

    self.topTitleLabel = [[UILabel alloc] init];
    self.topTitleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.topTitleLabel.text = @"应用安装";
    self.topTitleLabel.font = [UIFont systemFontOfSize:17.0 weight:UIFontWeightSemibold];
    self.topTitleLabel.textAlignment = NSTextAlignmentCenter;

    UIImageSymbolConfiguration *infoSym = [UIImageSymbolConfiguration configurationWithPointSize:18.0 weight:UIFontWeightMedium];
    UIButtonConfiguration *infoCfg = [UIButtonConfiguration plainButtonConfiguration];
    infoCfg.image = [UIImage systemImageNamed:@"info.circle" withConfiguration:infoSym];
    infoCfg.baseForegroundColor = [UIColor secondaryLabelColor];
    self.topInfoButton = [UIButton buttonWithConfiguration:infoCfg primaryAction:nil];
    self.topInfoButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.topInfoButton.hidden = YES;
    [self.topInfoButton addTarget:self action:@selector(onToggleDetailsTap) forControlEvents:UIControlEventTouchUpInside];

    [topBar addSubview:self.topTitleLabel];
    [topBar addSubview:self.topInfoButton];
    [NSLayoutConstraint activateConstraints:@[
        [topBar.heightAnchor constraintEqualToConstant:48.0],

        [self.topInfoButton.trailingAnchor constraintEqualToAnchor:topBar.trailingAnchor constant:-16.0],
        [self.topInfoButton.centerYAnchor constraintEqualToAnchor:topBar.centerYAnchor],
        [self.topInfoButton.widthAnchor constraintEqualToConstant:36.0],
        [self.topInfoButton.heightAnchor constraintEqualToConstant:36.0],

        [self.topTitleLabel.centerXAnchor constraintEqualToAnchor:topBar.centerXAnchor],
        [self.topTitleLabel.centerYAnchor constraintEqualToAnchor:topBar.centerYAnchor],
        [self.topTitleLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:topBar.leadingAnchor constant:56.0],
        [self.topTitleLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.topInfoButton.leadingAnchor constant:-8.0],
    ]];

    /* 2. Bottom Fixed Dual Capsule Action Bar */
    UIButtonConfiguration *cancelCfg = rwApplySemiboldTitleFont([UIButtonConfiguration grayButtonConfiguration], 17.0);
    cancelCfg.title = @"取消";
    cancelCfg.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    cancelCfg.baseForegroundColor = [UIColor labelColor];
    self.cancelButton = [UIButton buttonWithConfiguration:cancelCfg primaryAction:nil];
    self.cancelButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.cancelButton addTarget:self action:@selector(onCancelTap) forControlEvents:UIControlEventTouchUpInside];

    UIButtonConfiguration *primCfg = rwApplySemiboldTitleFont([UIButtonConfiguration filledButtonConfiguration], 17.0);
    primCfg.title = @"安装";
    primCfg.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    primCfg.baseBackgroundColor = [UIColor systemBlueColor];
    self.primaryButton = [UIButton buttonWithConfiguration:primCfg primaryAction:nil];
    self.primaryButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.primaryButton.enabled = NO;
    [self.primaryButton addTarget:self action:@selector(onPrimaryTap) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *btnStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.cancelButton, self.primaryButton]];
    btnStack.translatesAutoresizingMaskIntoConstraints = NO;
    btnStack.axis = UILayoutConstraintAxisHorizontal;
    btnStack.spacing = 14.0;
    btnStack.distribution = UIStackViewDistributionFillEqually;

    /* 3. Scrollable Centered Body */
    UIScrollView *scrollView = [[UIScrollView alloc] init];
    scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    scrollView.showsVerticalScrollIndicator = YES;
    scrollView.alwaysBounceVertical = YES;

    UIView *contentView = [[UIView alloc] init];
    contentView.translatesAutoresizingMaskIntoConstraints = NO;
    [scrollView addSubview:contentView];

    /* Hero Icon with subtle elevation */
    UIView *iconShadowView = [[UIView alloc] init];
    iconShadowView.translatesAutoresizingMaskIntoConstraints = NO;
    iconShadowView.layer.shadowColor = [[UIColor blackColor] CGColor];
    iconShadowView.layer.shadowOpacity = 0.14f;
    iconShadowView.layer.shadowRadius = 14.0;
    iconShadowView.layer.shadowOffset = CGSizeMake(0.0, 6.0);

    self.iconView = [[UIImageView alloc] init];
    self.iconView.translatesAutoresizingMaskIntoConstraints = NO;
    self.iconView.layer.cornerRadius = 22.0;
    self.iconView.layer.cornerCurve = kCACornerCurveContinuous;
    self.iconView.layer.masksToBounds = YES;
    self.iconView.layer.borderWidth = 0.5;
    self.iconView.layer.borderColor = [[UIColor colorWithWhite:0.5 alpha:0.20] CGColor];
    self.iconView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.iconView.contentMode = UIViewContentModeCenter;
    self.iconView.tintColor = [UIColor systemBlueColor];
    UIImageSymbolConfiguration *placeholderSym = [UIImageSymbolConfiguration configurationWithPointSize:40.0 weight:UIFontWeightRegular];
    self.iconView.image = [UIImage systemImageNamed:@"app.dashed" withConfiguration:placeholderSym];
    [iconShadowView addSubview:self.iconView];

    [NSLayoutConstraint activateConstraints:@[
        [iconShadowView.widthAnchor constraintEqualToConstant:96.0],
        [iconShadowView.heightAnchor constraintEqualToConstant:96.0],
        [self.iconView.topAnchor constraintEqualToAnchor:iconShadowView.topAnchor],
        [self.iconView.bottomAnchor constraintEqualToAnchor:iconShadowView.bottomAnchor],
        [self.iconView.leadingAnchor constraintEqualToAnchor:iconShadowView.leadingAnchor],
        [self.iconView.trailingAnchor constraintEqualToAnchor:iconShadowView.trailingAnchor],
    ]];

    self.titleLabel = [[UILabel alloc] init];
    self.titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.titleLabel.text = [[self.ipaPath lastPathComponent] stringByDeletingPathExtension] ?: @"正在读取应用";
    self.titleLabel.font = [UIFont systemFontOfSize:24.0 weight:UIFontWeightBold];
    self.titleLabel.textColor = [UIColor labelColor];
    self.titleLabel.textAlignment = NSTextAlignmentCenter;
    self.titleLabel.numberOfLines = 2;

    self.subtitleLabel = [[UILabel alloc] init];
    self.subtitleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.subtitleLabel.text = @"正在解析安装包信息...";
    self.subtitleLabel.font = [UIFont systemFontOfSize:14.5 weight:UIFontWeightRegular];
    self.subtitleLabel.textColor = [UIColor secondaryLabelColor];
    self.subtitleLabel.textAlignment = NSTextAlignmentCenter;
    self.subtitleLabel.numberOfLines = 1;
    self.subtitleLabel.lineBreakMode = NSLineBreakByTruncatingTail;

    /* Status Pill */
    self.statusPillView = [[UIView alloc] init];
    self.statusPillView.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusPillView.layer.cornerRadius = 15.0;
    self.statusPillView.layer.cornerCurve = kCACornerCurveContinuous;
    self.statusPillView.backgroundColor = [UIColor secondarySystemBackgroundColor];

    self.pillSpinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.pillSpinner.translatesAutoresizingMaskIntoConstraints = NO;
    self.pillSpinner.transform = CGAffineTransformMakeScale(0.8, 0.8);
    [self.pillSpinner startAnimating];

    self.pillIconView = [[UIImageView alloc] init];
    self.pillIconView.translatesAutoresizingMaskIntoConstraints = NO;
    self.pillIconView.contentMode = UIViewContentModeScaleAspectFit;
    self.pillIconView.hidden = YES;
    [NSLayoutConstraint activateConstraints:@[
        [self.pillIconView.widthAnchor constraintEqualToConstant:15.0],
        [self.pillIconView.heightAnchor constraintEqualToConstant:15.0],
    ]];

    self.pillLabel = [[UILabel alloc] init];
    self.pillLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.pillLabel.text = @"正在检查签名与兼容性...";
    self.pillLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightMedium];
    self.pillLabel.textColor = [UIColor secondaryLabelColor];
    self.pillLabel.numberOfLines = 1;

    UIStackView *pillStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.pillSpinner, self.pillIconView, self.pillLabel]];
    pillStack.translatesAutoresizingMaskIntoConstraints = NO;
    pillStack.axis = UILayoutConstraintAxisHorizontal;
    pillStack.alignment = UIStackViewAlignmentCenter;
    pillStack.spacing = 6.0;
    [self.statusPillView addSubview:pillStack];

    [NSLayoutConstraint activateConstraints:@[
        [self.statusPillView.heightAnchor constraintGreaterThanOrEqualToConstant:30.0],
        [pillStack.topAnchor constraintEqualToAnchor:self.statusPillView.topAnchor constant:6.0],
        [pillStack.bottomAnchor constraintEqualToAnchor:self.statusPillView.bottomAnchor constant:-6.0],
        [pillStack.leadingAnchor constraintEqualToAnchor:self.statusPillView.leadingAnchor constant:12.0],
        [pillStack.trailingAnchor constraintEqualToAnchor:self.statusPillView.trailingAnchor constant:-12.0],
    ]];

    /* Middle State 1: Pre-Install Group */
    self.promptLabel = [[UILabel alloc] init];
    self.promptLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.promptLabel.text = @"即将准备安装此应用";
    self.promptLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
    self.promptLabel.textColor = [UIColor secondaryLabelColor];
    self.promptLabel.textAlignment = NSTextAlignmentCenter;
    self.promptLabel.numberOfLines = 2;

    UISwitch *delSw = nil;
    self.deleteRow = [self makeSwitchRowWithTitle:@"安装完成后删除原安装包" switchOut:&delSw];
    self.deleteSourceSwitch = delSw;
    self.deleteSourceSwitch.on = NO;
    self.deleteRow.hidden = !self.canDeleteSource;

    self.rowSeparator = [[UIView alloc] init];
    self.rowSeparator.translatesAutoresizingMaskIntoConstraints = NO;
    self.rowSeparator.backgroundColor = [UIColor separatorColor];
    self.rowSeparator.hidden = YES;
    [NSLayoutConstraint activateConstraints:@[
        [self.rowSeparator.heightAnchor constraintEqualToConstant:0.5],
    ]];

    UISwitch *fpSw = nil;
    self.fpdecRow = [self makeSwitchRowWithTitle:@"尝试使用本机凭据解密 (未砸壳包)" switchOut:&fpSw];
    self.fpdecSwitch = fpSw;
    self.fpdecSwitch.on = [[NSFileManager defaultManager] fileExistsAtPath:kFpArmedMarker];
    self.fpdecRow.hidden = YES;

    UIStackView *optInnerStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.deleteRow, self.rowSeparator, self.fpdecRow]];
    optInnerStack.translatesAutoresizingMaskIntoConstraints = NO;
    optInnerStack.axis = UILayoutConstraintAxisVertical;
    optInnerStack.spacing = 0.0;

    self.optionsCard = [[UIView alloc] init];
    self.optionsCard.translatesAutoresizingMaskIntoConstraints = NO;
    self.optionsCard.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.optionsCard.layer.cornerRadius = 16.0;
    self.optionsCard.layer.cornerCurve = kCACornerCurveContinuous;
    self.optionsCard.hidden = YES;
    [self.optionsCard addSubview:optInnerStack];
    [NSLayoutConstraint activateConstraints:@[
        [optInnerStack.topAnchor constraintEqualToAnchor:self.optionsCard.topAnchor],
        [optInnerStack.bottomAnchor constraintEqualToAnchor:self.optionsCard.bottomAnchor],
        [optInnerStack.leadingAnchor constraintEqualToAnchor:self.optionsCard.leadingAnchor],
        [optInnerStack.trailingAnchor constraintEqualToAnchor:self.optionsCard.trailingAnchor],
    ]];

    self.detailsStack = [[UIStackView alloc] init];
    self.detailsStack.translatesAutoresizingMaskIntoConstraints = NO;
    self.detailsStack.axis = UILayoutConstraintAxisVertical;
    self.detailsStack.spacing = 2.0;

    self.detailsCard = [[UIView alloc] init];
    self.detailsCard.translatesAutoresizingMaskIntoConstraints = NO;
    self.detailsCard.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.detailsCard.layer.cornerRadius = 16.0;
    self.detailsCard.layer.cornerCurve = kCACornerCurveContinuous;
    self.detailsCard.hidden = YES;
    [self.detailsCard addSubview:self.detailsStack];
    [NSLayoutConstraint activateConstraints:@[
        [self.detailsStack.topAnchor constraintEqualToAnchor:self.detailsCard.topAnchor constant:8.0],
        [self.detailsStack.bottomAnchor constraintEqualToAnchor:self.detailsCard.bottomAnchor constant:-8.0],
        [self.detailsStack.leadingAnchor constraintEqualToAnchor:self.detailsCard.leadingAnchor],
        [self.detailsStack.trailingAnchor constraintEqualToAnchor:self.detailsCard.trailingAnchor],
    ]];

    self.preInstallGroup = [[UIStackView alloc] initWithArrangedSubviews:@[self.promptLabel, self.optionsCard, self.detailsCard]];
    self.preInstallGroup.translatesAutoresizingMaskIntoConstraints = NO;
    self.preInstallGroup.axis = UILayoutConstraintAxisVertical;
    self.preInstallGroup.spacing = 16.0;

    /* Middle State 2: Installing Progress Group */
    self.percentLabel = [[UILabel alloc] init];
    self.percentLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.percentLabel.text = @"0%";
    self.percentLabel.font = [UIFont monospacedDigitSystemFontOfSize:40.0 weight:UIFontWeightBold];
    self.percentLabel.textColor = [UIColor labelColor];
    self.percentLabel.textAlignment = NSTextAlignmentCenter;

    self.progressTrack = [[UIView alloc] init];
    self.progressTrack.translatesAutoresizingMaskIntoConstraints = NO;
    self.progressTrack.backgroundColor = [UIColor tertiarySystemFillColor];
    self.progressTrack.layer.cornerRadius = 5.0;
    self.progressTrack.layer.masksToBounds = YES;

    self.progressFill = [[UIView alloc] init];
    self.progressFill.translatesAutoresizingMaskIntoConstraints = NO;
    self.progressFill.backgroundColor = [UIColor systemBlueColor];
    self.progressFill.layer.cornerRadius = 5.0;
    [self.progressTrack addSubview:self.progressFill];

    self.progressWidthConstraint = [self.progressFill.widthAnchor constraintEqualToAnchor:self.progressTrack.widthAnchor multiplier:0.03];
    [NSLayoutConstraint activateConstraints:@[
        [self.progressTrack.heightAnchor constraintEqualToConstant:10.0],
        [self.progressFill.topAnchor constraintEqualToAnchor:self.progressTrack.topAnchor],
        [self.progressFill.bottomAnchor constraintEqualToAnchor:self.progressTrack.bottomAnchor],
        [self.progressFill.leadingAnchor constraintEqualToAnchor:self.progressTrack.leadingAnchor],
        self.progressWidthConstraint,
    ]];

    self.stageLabel = [[UILabel alloc] init];
    self.stageLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.stageLabel.text = @"正在准备安装...";
    self.stageLabel.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightMedium];
    self.stageLabel.textColor = [UIColor labelColor];
    self.stageLabel.textAlignment = NSTextAlignmentCenter;
    self.stageLabel.numberOfLines = 2;

    UILabel *progressHintLabel = [[UILabel alloc] init];
    progressHintLabel.translatesAutoresizingMaskIntoConstraints = NO;
    progressHintLabel.text = @"安装过程中请勿退出此页面";
    progressHintLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightRegular];
    progressHintLabel.textColor = [UIColor secondaryLabelColor];
    progressHintLabel.textAlignment = NSTextAlignmentCenter;

    self.progressGroup = [[UIStackView alloc] initWithArrangedSubviews:@[
        self.percentLabel, self.progressTrack, self.stageLabel, progressHintLabel
    ]];
    self.progressGroup.translatesAutoresizingMaskIntoConstraints = NO;
    self.progressGroup.axis = UILayoutConstraintAxisVertical;
    self.progressGroup.alignment = UIStackViewAlignmentCenter;
    self.progressGroup.spacing = 14.0;
    self.progressGroup.hidden = YES;

    [NSLayoutConstraint activateConstraints:@[
        [self.progressTrack.widthAnchor constraintEqualToAnchor:self.progressGroup.widthAnchor],
    ]];

    /* Middle State 3: Result Group */
    self.resultIconView = [[UIImageView alloc] init];
    self.resultIconView.translatesAutoresizingMaskIntoConstraints = NO;
    self.resultIconView.contentMode = UIViewContentModeScaleAspectFit;
    [NSLayoutConstraint activateConstraints:@[
        [self.resultIconView.widthAnchor constraintEqualToConstant:60.0],
        [self.resultIconView.heightAnchor constraintEqualToConstant:60.0],
    ]];

    self.resultTitleLabel = [[UILabel alloc] init];
    self.resultTitleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.resultTitleLabel.font = [UIFont systemFontOfSize:22.0 weight:UIFontWeightBold];
    self.resultTitleLabel.textColor = [UIColor labelColor];
    self.resultTitleLabel.textAlignment = NSTextAlignmentCenter;

    self.resultSubtitleLabel = [[UILabel alloc] init];
    self.resultSubtitleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.resultSubtitleLabel.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightRegular];
    self.resultSubtitleLabel.textColor = [UIColor secondaryLabelColor];
    self.resultSubtitleLabel.textAlignment = NSTextAlignmentCenter;
    self.resultSubtitleLabel.numberOfLines = 0;

    self.resultGroup = [[UIStackView alloc] initWithArrangedSubviews:@[
        self.resultIconView, self.resultTitleLabel, self.resultSubtitleLabel
    ]];
    self.resultGroup.translatesAutoresizingMaskIntoConstraints = NO;
    self.resultGroup.axis = UILayoutConstraintAxisVertical;
    self.resultGroup.alignment = UIStackViewAlignmentCenter;
    self.resultGroup.spacing = 10.0;
    self.resultGroup.hidden = YES;

    UIStackView *stateStack = [[UIStackView alloc] initWithArrangedSubviews:@[
        self.preInstallGroup, self.progressGroup, self.resultGroup
    ]];
    stateStack.translatesAutoresizingMaskIntoConstraints = NO;
    stateStack.axis = UILayoutConstraintAxisVertical;
    stateStack.spacing = 0.0;

    [contentView addSubview:iconShadowView];
    [contentView addSubview:self.titleLabel];
    [contentView addSubview:self.subtitleLabel];
    [contentView addSubview:self.statusPillView];
    [contentView addSubview:stateStack];

    [self.view addSubview:topBar];
    [self.view addSubview:scrollView];
    [self.view addSubview:btnStack];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [topBar.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [topBar.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [topBar.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],

        [btnStack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24.0],
        [btnStack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24.0],
        [btnStack.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-16.0],
        [btnStack.heightAnchor constraintEqualToConstant:52.0],

        [scrollView.topAnchor constraintEqualToAnchor:topBar.bottomAnchor],
        [scrollView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [scrollView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],
        [scrollView.bottomAnchor constraintEqualToAnchor:btnStack.topAnchor constant:-12.0],

        [contentView.topAnchor constraintEqualToAnchor:scrollView.contentLayoutGuide.topAnchor],
        [contentView.bottomAnchor constraintEqualToAnchor:scrollView.contentLayoutGuide.bottomAnchor],
        [contentView.leadingAnchor constraintEqualToAnchor:scrollView.contentLayoutGuide.leadingAnchor],
        [contentView.trailingAnchor constraintEqualToAnchor:scrollView.contentLayoutGuide.trailingAnchor],
        [contentView.widthAnchor constraintEqualToAnchor:scrollView.frameLayoutGuide.widthAnchor],

        [iconShadowView.topAnchor constraintEqualToAnchor:contentView.topAnchor constant:36.0],
        [iconShadowView.centerXAnchor constraintEqualToAnchor:contentView.centerXAnchor],

        [self.titleLabel.topAnchor constraintEqualToAnchor:iconShadowView.bottomAnchor constant:20.0],
        [self.titleLabel.leadingAnchor constraintEqualToAnchor:contentView.leadingAnchor constant:28.0],
        [self.titleLabel.trailingAnchor constraintEqualToAnchor:contentView.trailingAnchor constant:-28.0],

        [self.subtitleLabel.topAnchor constraintEqualToAnchor:self.titleLabel.bottomAnchor constant:6.0],
        [self.subtitleLabel.leadingAnchor constraintEqualToAnchor:contentView.leadingAnchor constant:28.0],
        [self.subtitleLabel.trailingAnchor constraintEqualToAnchor:contentView.trailingAnchor constant:-28.0],

        [self.statusPillView.topAnchor constraintEqualToAnchor:self.subtitleLabel.bottomAnchor constant:14.0],
        [self.statusPillView.centerXAnchor constraintEqualToAnchor:contentView.centerXAnchor],
        [self.statusPillView.leadingAnchor constraintGreaterThanOrEqualToAnchor:contentView.leadingAnchor constant:28.0],
        [self.statusPillView.trailingAnchor constraintLessThanOrEqualToAnchor:contentView.trailingAnchor constant:-28.0],

        [stateStack.topAnchor constraintEqualToAnchor:self.statusPillView.bottomAnchor constant:34.0],
        [stateStack.leadingAnchor constraintEqualToAnchor:contentView.leadingAnchor constant:24.0],
        [stateStack.trailingAnchor constraintEqualToAnchor:contentView.trailingAnchor constant:-24.0],
        [stateStack.bottomAnchor constraintEqualToAnchor:contentView.bottomAnchor constant:-20.0],
    ]];
}

- (void)populateDetailsCardWithResult:(NSDictionary *)result {
    for (UIView *sub in [self.detailsStack.arrangedSubviews copy]) {
        [self.detailsStack removeArrangedSubview:sub];
        [sub removeFromSuperview];
    }

    NSString *bid = [result[@"bundle_id"] description] ?: @"-";
    uint64_t zipSize = [result[@"zip_size"] unsignedLongLongValue];
    uint64_t unpackedSize = [result[@"unpacked_size"] unsignedLongLongValue];
    uint64_t diskFree = [result[@"disk_free"] unsignedLongLongValue];
    BOOL arm64e = [result[@"has_arm64e"] boolValue];
    BOOL arm64 = [result[@"has_arm64"] boolValue];
    NSString *archStr = (arm64 && arm64e) ? @"arm64 + arm64e" : (arm64e ? @"arm64e" : (arm64 ? @"arm64" : @"未知"));

    NSArray<NSArray<NSString *> *> *rows = @[
        @[@"应用标识", bid.length ? bid : [result[@"app_dir"] description] ?: @"-"],
        @[@"安装包大小", rwFormatBytes(zipSize)],
        @[@"解压后体积", rwFormatBytes(unpackedSize)],
        @[@"可用空间", rwFormatBytes(diskFree)],
        @[@"芯片架构", archStr],
    ];
    for (NSArray<NSString *> *pair in rows) {
        [self.detailsStack addArrangedSubview:[self makeDetailRowWithKey:pair[0] value:pair[1]]];
    }
}

- (void)onToggleDetailsTap {
    if (self.installing || self.inspectResult == nil) return;
    self.detailsVisible = !self.detailsVisible;
    [UIView animateWithDuration:0.22 animations:^{
        self.detailsCard.hidden = !self.detailsVisible;
        UIImageSymbolConfiguration *infoSym = [UIImageSymbolConfiguration configurationWithPointSize:18.0 weight:UIFontWeightMedium];
        UIButtonConfiguration *cfg = [self.topInfoButton.configuration copy];
        cfg.image = [UIImage systemImageNamed:(self.detailsVisible ? @"info.circle.fill" : @"info.circle")
                             withConfiguration:infoSym];
        cfg.baseForegroundColor = self.detailsVisible ? [UIColor systemBlueColor] : [UIColor secondaryLabelColor];
        self.topInfoButton.configuration = cfg;
        [self.view layoutIfNeeded];
    }];
}

- (void)showBlockedResultWithPill:(NSString *)pillText
                            title:(NSString *)title
                         subtitle:(NSString *)subtitle {
    [self setStatusPillIcon:@"xmark.octagon.fill" color:[UIColor systemRedColor] text:pillText spinning:NO];
    [self setStageResult];
    UIImageSymbolConfiguration *sym = [UIImageSymbolConfiguration configurationWithPointSize:54.0 weight:UIFontWeightMedium];
    self.resultIconView.image = [UIImage systemImageNamed:@"xmark.circle.fill" withConfiguration:sym];
    self.resultIconView.tintColor = [UIColor systemRedColor];
    self.resultTitleLabel.text = title;
    self.resultSubtitleLabel.text = subtitle;

    UIButtonConfiguration *cCfg = [self.cancelButton.configuration copy];
    cCfg.title = @"关闭";
    self.cancelButton.configuration = cCfg;
    self.primaryButton.hidden = YES;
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

        if (!ok || result == nil) {
            s.titleLabel.text = @"无法安装此应用";
            s.subtitleLabel.text = [s.ipaPath lastPathComponent] ?: @"安装包无效";
            [s showBlockedResultWithPill:(errCode ?: @"安装包解析失败")
                                   title:@"无法读取安装包"
                                subtitle:(errMsg ?: @"未能识别有效的 iOS 应用包 (.ipa)")];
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
        NSString *ver = [result[@"version"] description] ?: @"";
        uint64_t zipSize = [result[@"zip_size"] unsignedLongLongValue];
        BOOL hasSpace = [result[@"has_space"] boolValue];
        BOOL isEnc = [result[@"is_encrypted"] boolValue];
        BOOL exists = [result[@"exists_installed"] boolValue];
        BOOL isProt = [result[@"is_protected"] boolValue];

        s.titleLabel.text = name;
        s.subtitleLabel.text = ver.length
            ? [NSString stringWithFormat:@"版本 %@  ·  %@", ver, rwFormatBytes(zipSize)]
            : rwFormatBytes(zipSize);

        [s populateDetailsCardWithResult:result];
        s.topInfoButton.hidden = NO;

        if (isProt) {
            [s showBlockedResultWithPill:@"系统核心组件 · 禁止覆盖"
                                   title:@"无法安装此应用"
                                subtitle:@"这是受保护的系统越狱组件，不能被替换。"];
            return;
        }
        if (!hasSpace) {
            [s showBlockedResultWithPill:@"手机可用空间不足"
                                   title:@"可用空间不足"
                                subtitle:@"需要更多存储空间才能解压并安装此应用，请先清理旧应用或安装包。"];
            return;
        }

        if (isEnc) {
            s.fpdecRow.hidden = NO;
            [s setStatusPillIcon:@"exclamationmark.shield.fill"
                           color:[UIColor systemOrangeColor]
                            text:@"未砸壳加密包 · 需尝试解密"
                        spinning:NO];
        } else if (exists) {
            [s setStatusPillIcon:@"arrow.triangle.2.circlepath.circle.fill"
                           color:[UIColor systemBlueColor]
                            text:@"已安装同名应用 · 将覆盖更新"
                        spinning:NO];
        } else {
            [s setStatusPillIcon:@"checkmark.shield.fill"
                           color:[UIColor systemGreenColor]
                            text:@"安全校验通过 · 准备安装"
                        spinning:NO];
        }

        [s setStagePreInstall];
        s.promptLabel.text = exists ? @"是否要更新手机上的此应用？" : @"是否要安装此应用？";
        s.promptLabel.textColor = [UIColor labelColor];

        s.deleteRow.hidden = !s.canDeleteSource;
        s.rowSeparator.hidden = (s.deleteRow.hidden || s.fpdecRow.hidden);
        s.optionsCard.hidden = (s.deleteRow.hidden && s.fpdecRow.hidden);

        UIButtonConfiguration *cfg = [s.primaryButton.configuration copy];
        cfg.title = exists ? @"更新" : @"安装";
        cfg.baseBackgroundColor = [UIColor systemBlueColor];
        s.primaryButton.configuration = cfg;
        s.primaryButton.hidden = NO;
        s.primaryButton.enabled = YES;
    }];
}

- (void)onCancelTap {
    if (self.installing) return;
    BOOL done = self.installSucceeded;
    [self cleanupTempFilesAndScope];
    if (self.standaloneMode) {
        self.shouldResetOnBackground = YES;
        if (self.sourceBundleID.length > 0) {
            rwOpenBundleID(self.sourceBundleID);
        } else {
            rwSuspendApp();
        }
        return;
    }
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
        NSString *bid = [self.installedBundleID copy];
        [self cleanupTempFilesAndScope];
        self.shouldResetOnBackground = YES;
        /* Launch installed app directly WITHOUT dismissing to prevent flashing the installer homepage */
        if (bid.length > 0) {
            rwOpenBundleID(bid);
        } else if (self.standaloneMode) {
            rwSuspendApp();
        }
        return;
    }

    if (self.installing) return;
    self.installing = YES;
    self.topInfoButton.hidden = YES;
    self.cancelButton.enabled = NO;
    self.primaryButton.enabled = NO;
    self.fpdecSwitch.enabled = NO;
    self.deleteSourceSwitch.enabled = NO;

    UIButtonConfiguration *busyCfg = [self.primaryButton.configuration copy];
    busyCfg.title = @"正在安装...";
    self.primaryButton.configuration = busyCfg;

    self.percentLabel.text = @"0%";
    self.stageLabel.text = @"正在启动安装程序...";
    [self updateProgressFraction:0.03f];
    [self setStatusPillIcon:@"" color:[UIColor secondaryLabelColor] text:@"正在安装应用..." spinning:YES];
    [self setStageInstalling];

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
        int clampedPct = (pct < 0) ? 0 : ((pct > 100) ? 100 : pct);
        s.percentLabel.text = [NSString stringWithFormat:@"%d%%", clampedPct];
        if (message.length > 0) {
            s.stageLabel.text = message;
        }
        [s updateProgressFraction:(float)clampedPct / 100.0f];
    }
                          completion:^(BOOL ok, NSDictionary *result, NSString *errCode, NSString *errMsg) {
        __strong typeof(weakSelf) s = weakSelf;
        if (s == nil) return;
        s.installing = NO;
        s.cancelButton.enabled = YES;

        [s setStageResult];
        UIImageSymbolConfiguration *resSym = [UIImageSymbolConfiguration configurationWithPointSize:54.0 weight:UIFontWeightMedium];

        if (ok) {
            s.installSucceeded = YES;
            s.installedBundleID = [result[@"bundle_id"] description] ?: s.inspectResult[@"bundle_id"];
            [s setStatusPillIcon:@"checkmark.circle.fill"
                           color:[UIColor systemGreenColor]
                            text:@"已完成签名并注册到桌面"
                        spinning:NO];

            s.resultIconView.image = [UIImage systemImageNamed:@"checkmark.circle.fill" withConfiguration:resSym];
            s.resultIconView.tintColor = [UIColor systemGreenColor];
            s.resultTitleLabel.text = @"安装完成";
            s.resultSubtitleLabel.text = @"应用已添加到桌面，长按图标即可卸载";

            UIButtonConfiguration *cCfg = [s.cancelButton.configuration copy];
            cCfg.title = @"完成";
            s.cancelButton.configuration = cCfg;

            UIButtonConfiguration *pCfg = [s.primaryButton.configuration copy];
            pCfg.title = @"打开";
            pCfg.baseBackgroundColor = [UIColor systemGreenColor];
            s.primaryButton.configuration = pCfg;
            BOOL canOpen = (s.installedBundleID.length > 0);
            s.primaryButton.hidden = !canOpen;
            s.primaryButton.enabled = canOpen;
        } else {
            [s setStatusPillIcon:@"xmark.octagon.fill"
                           color:[UIColor systemRedColor]
                            text:@"安装未完成"
                        spinning:NO];

            s.resultIconView.image = [UIImage systemImageNamed:@"xmark.circle.fill" withConfiguration:resSym];
            s.resultIconView.tintColor = [UIColor systemRedColor];
            s.resultTitleLabel.text = @"安装失败";
            s.resultSubtitleLabel.text = errCode.length
                ? [NSString stringWithFormat:@"%@ (%@)", errMsg ?: @"安装过程中出现错误", errCode]
                : (errMsg ?: @"安装过程中出现未知错误");

            UIButtonConfiguration *cCfg = [s.cancelButton.configuration copy];
            cCfg.title = @"关闭";
            s.cancelButton.configuration = cCfg;

            UIButtonConfiguration *pCfg = [s.primaryButton.configuration copy];
            pCfg.title = @"重试";
            pCfg.baseBackgroundColor = [UIColor systemBlueColor];
            s.primaryButton.configuration = pCfg;
            s.primaryButton.hidden = NO;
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
@property (nonatomic, strong) UIButton *moreButton;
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

        UIImageSymbolConfiguration *moreSym = [UIImageSymbolConfiguration configurationWithPointSize:18.0 weight:UIFontWeightRegular];
        UIButtonConfiguration *moreCfg = [UIButtonConfiguration plainButtonConfiguration];
        moreCfg.image = [UIImage systemImageNamed:@"ellipsis.circle" withConfiguration:moreSym];
        moreCfg.baseForegroundColor = [UIColor secondaryLabelColor];
        moreCfg.contentInsets = NSDirectionalEdgeInsetsZero;
        self.moreButton = [UIButton buttonWithConfiguration:moreCfg primaryAction:nil];
        self.moreButton.translatesAutoresizingMaskIntoConstraints = NO;
        self.moreButton.showsMenuAsPrimaryAction = YES;

        [self.contentView addSubview:self.nameLabel];
        [self.contentView addSubview:self.detailLabel];
        [self.contentView addSubview:self.sizeLabel];
        [self.contentView addSubview:self.moreButton];

        [NSLayoutConstraint activateConstraints:@[
            [self.nameLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:10.0],
            [self.nameLabel.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16.0],
            [self.nameLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.sizeLabel.leadingAnchor constant:-10.0],

            [self.detailLabel.topAnchor constraintEqualToAnchor:self.nameLabel.bottomAnchor constant:3.0],
            [self.detailLabel.leadingAnchor constraintEqualToAnchor:self.nameLabel.leadingAnchor],
            [self.detailLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.sizeLabel.leadingAnchor constant:-10.0],
            [self.detailLabel.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-10.0],

            [self.moreButton.centerYAnchor constraintEqualToAnchor:self.contentView.centerYAnchor],
            [self.moreButton.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-12.0],
            [self.moreButton.widthAnchor constraintEqualToConstant:34.0],
            [self.moreButton.heightAnchor constraintEqualToConstant:34.0],

            [self.sizeLabel.centerYAnchor constraintEqualToAnchor:self.contentView.centerYAnchor],
            [self.sizeLabel.trailingAnchor constraintEqualToAnchor:self.moreButton.leadingAnchor constant:-6.0],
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
@end

@implementation RWMainViewController

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self != nil) {
        _apps = @[];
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

- (void)buildTableHeader {
    UIView *hdr = [[UIView alloc] initWithFrame:CGRectMake(0.0, 0.0, 320.0, 146.0)];

    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor secondarySystemGroupedBackgroundColor];
    card.layer.cornerRadius = 16.0;
    card.layer.cornerCurve = kCACornerCurveContinuous;

    self.storageLabel = [[UILabel alloc] init];
    self.storageLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.storageLabel.font = [UIFont monospacedDigitSystemFontOfSize:13.0 weight:UIFontWeightMedium];
    self.storageLabel.textColor = [UIColor secondaryLabelColor];
    self.storageLabel.text = @"手机可用空间：读取中...";

    self.storageBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    self.storageBar.translatesAutoresizingMaskIntoConstraints = NO;

    UIButtonConfiguration *pickCfg = rwApplySemiboldTitleFont([UIButtonConfiguration filledButtonConfiguration], 16.0);
    pickCfg.title = @"选择 IPA 文件安装";
    pickCfg.image = [UIImage systemImageNamed:@"plus.app.fill"];
    pickCfg.imagePadding = 8.0;
    pickCfg.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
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
        s.storageLabel.text = [NSString stringWithFormat:@"手机可用空间 %@ / 共 %@",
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

    __weak typeof(self) weakSelf = self;
    void (^presentBlock)(void) = ^{
        [weakSelf presentModalInstallerForURL:url];
    };
    id<UIViewControllerTransitionCoordinator> tc = controller.transitionCoordinator;
    if (tc != nil) {
        [tc animateAlongsideTransition:nil completion:^(__unused id<UIViewControllerTransitionCoordinatorContext> ctx) {
            presentBlock();
        }];
    } else {
        dispatch_async(dispatch_get_main_queue(), presentBlock);
    }
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    (void)controller;
}

- (void)presentModalInstallerForURL:(NSURL *)url {
    if (url == nil || self.presentedViewController != nil) return;
    RWFullScreenInstallerViewController *vc = [[RWFullScreenInstallerViewController alloc] init];
    vc.modalPresentationStyle = UIModalPresentationFullScreen;
    vc.standaloneMode = NO;
    vc.incomingURL = url;
    __weak typeof(self) weakSelf = self;
    vc.onDidFinishInstall = ^(BOOL installed) {
        if (installed) {
            [weakSelf reloadInstalledApps];
        }
    };
    [self presentViewController:vc animated:YES completion:nil];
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
    if (section == 0) return @"已安装的应用";
    return @"使用说明";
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
        NSString *appDir = [app[@"app_dir"] description] ?: @"";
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

        if (isProt || appDir.length == 0) {
            cell.moreButton.hidden = YES;
            cell.moreButton.menu = nil;
        } else {
            cell.moreButton.hidden = NO;
            __weak typeof(self) weakSelf = self;
            UIAction *openAct = [UIAction actionWithTitle:@"打开"
                                                    image:[UIImage systemImageNamed:@"arrow.up.forward.app"]
                                               identifier:nil
                                                  handler:^(__unused UIAction *action) {
                if (bid.length > 0) rwOpenBundleID(bid);
            }];
            UIAction *resignAct = [UIAction actionWithTitle:@"重新签名"
                                                      image:[UIImage systemImageNamed:@"signature"]
                                                 identifier:nil
                                                    handler:^(__unused UIAction *action) {
                [weakSelf runResignAppDir:appDir displayName:name];
            }];
            UIAction *delAct = [UIAction actionWithTitle:@"卸载"
                                                   image:[UIImage systemImageNamed:@"trash"]
                                              identifier:nil
                                                 handler:^(__unused UIAction *action) {
                [weakSelf confirmUninstallAppDir:appDir displayName:name];
            }];
            delAct.attributes = UIMenuElementAttributesDestructive;
            cell.moreButton.menu = [UIMenu menuWithTitle:@"" children:@[openAct, resignAct, delAct]];
        }
        return cell;
    }

    UITableViewCell *tip = [tableView dequeueReusableCellWithIdentifier:@"TipCell" forIndexPath:indexPath];
    UIListContentConfiguration *cfg = [tip defaultContentConfiguration];
    cfg.text = @"在 Safari 或「文件」中点击 .ipa 即可全屏安装。新装应用可直接长按桌面图标删除，也可在此点右侧「⋯」或左滑管理。";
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
                         message:[NSString stringWithFormat:@"将从手机移除 %@ 并删除桌面图标。", displayName]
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
                             message:ok ? [NSString stringWithFormat:@"已重新签名「%@」", displayName]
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
@property (nonatomic, strong) UINavigationController *mainNav;
@property (nonatomic, strong) RWMainViewController *mainVC;
@property (nonatomic, strong) RWFullScreenInstallerViewController *standaloneVC;
@end

@implementation RedwoodIPASceneDelegate

- (void)ensureMainNav {
    if (self.mainNav == nil) {
        self.mainVC = [[RWMainViewController alloc] init];
        self.mainNav = [[UINavigationController alloc] initWithRootViewController:self.mainVC];
    }
}

- (void)showStandaloneInstallerForContext:(UIOpenURLContext *)ctx {
    if (ctx == nil || ctx.URL == nil) return;
    NSURL *resolved = rwResolveIncomingURL(ctx.URL);
    if (resolved == nil) return;
    NSString *srcBID = rwExtractSourceBundleID(ctx.URL, ctx.options);

    if (self.standaloneVC != nil) {
        [self.standaloneVC cleanupTempFilesAndScope];
    }
    RWFullScreenInstallerViewController *vc = [[RWFullScreenInstallerViewController alloc] init];
    vc.standaloneMode = YES;
    vc.incomingURL = resolved;
    vc.sourceBundleID = srcBID;
    self.standaloneVC = vc;
    self.window.rootViewController = vc;
}

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions {
    (void)session;
    if (![scene isKindOfClass:[UIWindowScene class]]) return;

    UIWindowScene *windowScene = (UIWindowScene *)scene;
    self.window = [[UIWindow alloc] initWithWindowScene:windowScene];

    UIOpenURLContext *initialCtx = connectionOptions.URLContexts.anyObject;
    if (initialCtx != nil && initialCtx.URL != nil) {
        /* Standalone external launch: never mount homepage behind the installer */
        [self showStandaloneInstallerForContext:initialCtx];
    } else {
        [self ensureMainNav];
        self.window.rootViewController = self.mainNav;
    }
    [self.window makeKeyAndVisible];
}

- (void)scene:(UIScene *)scene openURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts {
    (void)scene;
    if (self.standaloneVC != nil && self.standaloneVC.installing) return;
    UIOpenURLContext *ctx = URLContexts.anyObject;
    if (ctx != nil && ctx.URL != nil) {
        [self showStandaloneInstallerForContext:ctx];
    }
}

- (void)sceneDidEnterBackground:(UIScene *)scene {
    (void)scene;
    if (self.standaloneVC != nil && !self.standaloneVC.installing && self.standaloneVC.shouldResetOnBackground) {
        [self.standaloneVC cleanupTempFilesAndScope];
        self.standaloneVC = nil;
        [self ensureMainNav];
        self.window.rootViewController = self.mainNav;
        [self.mainVC reloadInstalledApps];
    } else if (self.mainVC != nil &&
               [self.mainVC.presentedViewController isKindOfClass:[RWFullScreenInstallerViewController class]]) {
        RWFullScreenInstallerViewController *modal = (RWFullScreenInstallerViewController *)self.mainVC.presentedViewController;
        if (!modal.installing && modal.shouldResetOnBackground) {
            [modal cleanupTempFilesAndScope];
            [self.mainVC dismissViewControllerAnimated:NO completion:nil];
            [self.mainVC reloadInstalledApps];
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
