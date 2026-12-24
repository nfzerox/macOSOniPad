/*
 * btleserver_stub.m — Minimal stubs for iOS-only private frameworks linked by
 * retagged iPadOS BTLEServer (BulletinBoard, MediaExperience, StudyLog,
 * VisualVoicemail). Built as 4 distinct dylibs (-DSTUB_BB/ME/SL/VV) so macOS
 * dyld never sees duplicate LC_LOAD_DYLIB paths or duplicate ObjC classes.
 */
#import <Foundation/Foundation.h>

#if !defined(STUB_BB) && !defined(STUB_ME) && !defined(STUB_SL) && !defined(STUB_VV)
#define STUB_BB 1
#define STUB_ME 1
#define STUB_SL 1
#define STUB_VV 1
#endif

#ifdef STUB_BB
NSString *const BBBulletinContentTypeCallOther = @"callOther";
NSString *const BBBulletinContentTypeIncomingCall = @"incomingCall";
NSString *const BBBulletinContentTypeMessagingDirect = @"msgDirect";
NSString *const BBBulletinContentTypeMessagingGroup = @"msgGroup";
NSString *const BBBulletinContentTypeMissedCall = @"missedCall";
NSString *const BBBulletinContentTypeVoicemail = @"voicemail";

@interface BBObserver : NSObject
@end
@implementation BBObserver
@end
#endif

#ifdef STUB_ME
NSString *const AVSystemController_EffectiveVolumeDidChangeNotification = @"avVolChange";
NSString *const AVSystemController_EffectiveVolumeNotificationParameter_Category = @"avVolCat";
NSString *const AVSystemController_ServerConnectionDiedNotification = @"avDied";
NSString *const AVSystemController_SubscribeToNotificationsAttribute = @"avSub";

@interface AVSystemController : NSObject
+ (id)sharedAVSystemController;
@end
@implementation AVSystemController
+ (id)sharedAVSystemController { return nil; }
@end
#endif

#ifdef STUB_SL
@interface SLGLog : NSObject
+ (id)sharedInstance;
@end
@implementation SLGLog
+ (id)sharedInstance { return nil; }
@end
#endif

#ifdef STUB_VV
NSString *const VMVoicemailVoicemailsChangedNotification = @"vmChanged";

@interface VMVoicemailManager : NSObject
@end
@implementation VMVoicemailManager
@end
#endif
