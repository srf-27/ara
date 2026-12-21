use super::unique_test_pipe;
use ara_client::ipc::{ReadonlyPipeServer, pipe_name_for_current_user};
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{addr_of, null_mut},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SE_KERNEL_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorSacl, GetTokenInformation,
        LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, TOKEN_QUERY,
        TokenAppContainerSid, TokenIntegrityLevel, TokenUser,
    },
    Storage::FileSystem::FILE_ALL_ACCESS,
    System::{
        SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, SYSTEM_MANDATORY_LABEL_ACE_TYPE,
            SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // Both Win32 descriptor producers return a LocalAlloc allocation.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn synthetic(sddl: &str) -> Descriptor {
    let wide: Vec<_> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = null_mut();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    assert!(!sd.is_null());
    Descriptor(sd)
}

// Only called on validated kernel or Win32-parsed ACLs while their descriptor is alive.
unsafe fn matches_ace(acl: *const ACL, index: u32, kind: u32, mask: u32, sid: PSID) -> bool {
    let mut entry = null_mut();
    unsafe {
        if GetAce(acl, index, &mut entry) == 0 {
            return false;
        }
        let header = &*entry.cast::<ACE_HEADER>();
        if u32::from(header.AceType) != kind || header.AceFlags != 0 {
            return false;
        }
        // ACCESS_ALLOWED_ACE and SYSTEM_MANDATORY_LABEL_ACE both store mask then inline SID.
        let ace = entry.cast::<ACCESS_ALLOWED_ACE>();
        let actual = addr_of!((*ace).SidStart).cast_mut().cast();
        (*ace).Mask == mask
            && u32::from(header.AceSize) == 8 + GetLengthSid(sid)
            && EqualSid(actual, sid) != 0
    }
}

// SAFETY: sid must point to a live, valid SID for the call.
unsafe fn sid_string(sid: PSID) -> String {
    let mut out = null_mut();
    assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut out) }, 0);
    assert!(!out.is_null());
    // Win32 returns a null-terminated UTF-16 SID string allocated with LocalAlloc.
    unsafe {
        let mut len = 0;
        while *out.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(out, len));
        LocalFree(out.cast());
        text
    }
}

// SAFETY: all SIDs must remain live for the call. Only package may be null.
unsafe fn exact_descriptor(sd: &Descriptor, user: PSID, package: PSID, level: PSID) -> bool {
    let mut control = 0;
    let mut revision = 0;
    let (mut present, mut defaulted) = (0, 0);
    let (mut dacl, mut sacl) = (null_mut(), null_mut());
    // All ACL and token buffers outlive the ACE and SID comparisons.
    unsafe {
        GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) != 0
            && control & SE_DACL_PROTECTED != 0
            && GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) != 0
            && present != 0
            && !dacl.is_null()
            && (*dacl).AceCount == if package.is_null() { 1 } else { 2 }
            && matches_ace(dacl, 0, ACCESS_ALLOWED_ACE_TYPE, FILE_ALL_ACCESS, user)
            && (package.is_null()
                || matches_ace(dacl, 1, ACCESS_ALLOWED_ACE_TYPE, FILE_ALL_ACCESS, package))
            && GetSecurityDescriptorSacl(sd.0, &mut present, &mut sacl, &mut defaulted) != 0
            && present != 0
            && !sacl.is_null()
            && (*sacl).AceCount == 1
            && matches_ace(
                sacl,
                0,
                SYSTEM_MANDATORY_LABEL_ACE_TYPE,
                SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
                level,
            )
    }
}

fn listener_descriptor(server: &ReadonlyPipeServer) -> Descriptor {
    let mut sd = null_mut();
    let handle = server.listener_raw_handle().unwrap();
    assert_eq!(
        unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        },
        0
    );
    assert!(!sd.is_null());
    Descriptor(sd)
}

#[tokio::test]
async fn pipe_security_descriptor_is_protected_current_user_only_dacl() {
    use ara_proto::ipc::{Body, Command};
    let name = unique_test_pipe("dacl");
    let mut server = ReadonlyPipeServer::bind(name.clone(), Some(std::process::id())).unwrap();
    let first = listener_descriptor(&server);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (served, response) = tokio::join!(
            server.accept_one(),
            super::raw_rpc(&name, 1, Command::GetSnapshot(()))
        );
        served.unwrap();
        assert!(matches!(response.unwrap(), (1, Body::Snapshot(s)) if s.sequence == 1));
    })
    .await
    .unwrap();
    let next = listener_descriptor(&server);
    let mut token = null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // Each of these three token structures begins with a PSID into its caller-owned buffer.
    let read = |class, storage: &mut [usize; 32]| {
        let mut used = 0;
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    class,
                    storage.as_mut_ptr().cast(),
                    size_of_val(storage) as u32,
                    &mut used,
                )
            },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        assert!(used as usize >= size_of::<PSID>());
        unsafe { *storage.as_ptr().cast::<PSID>() }
    };
    let (mut u, mut p, mut l) = ([0; 32], [0; 32], [0; 32]);
    let user = read(TokenUser, &mut u);
    let package = read(TokenAppContainerSid, &mut p);
    let level = read(TokenIntegrityLevel, &mut l);
    assert!(!user.is_null() && !level.is_null());
    // The three token buffers stay in this scope until all descriptor checks finish.
    let matches = |sd: &Descriptor| unsafe { exact_descriptor(sd, user, package, level) };
    assert!(matches(&first));
    assert!(matches(&next));
    let name = pipe_name_for_current_user().unwrap();
    let user = unsafe { sid_string(user) };
    assert_eq!(name, format!(r"\\.\pipe\ara-control-{user}"));
    let level = unsafe { sid_string(level) };
    let app = if package.is_null() {
        String::new()
    } else {
        format!("(A;;FA;;;{})", unsafe { sid_string(package) })
    };
    let valid = format!("D:P(A;;FA;;;{user}){app}S:(ML;;NW;;;{level})");
    assert!(matches(&synthetic(&valid)));
    for extra in [
        "WD",
        "AU",
        "AN",
        "NU",
        "BG",
        "BU",
        "AC",
        "S-1-15-2-1",
        "S-1-5-21-1-2-3-1001",
    ] {
        let changed = valid.replace("S:", &format!("(A;;FA;;;{extra})S:"));
        assert!(!matches(&synthetic(&changed)));
    }
    for invalid in [
        valid.replace("D:P", "D:"),
        valid.replacen(";;FA;", ";;FR;", 1),
        valid.replacen("(A;", "(D;", 1),
        valid.replace(";;NW;", ";;NR;"),
        valid.replace(&level, if level == "S-1-16-4096" { "ME" } else { "LW" }),
        valid.split_once("S:").unwrap().0.to_owned(),
    ] {
        assert!(!matches(&synthetic(&invalid)));
    }
}

#[test]
fn sddl_trustee_matcher_handles_builtin_admin_alias_without_weakening_other_sids() {
    use windows_sys::Win32::Security::GetSecurityDescriptorOwner;

    let owner = |sd: &Descriptor| {
        let mut sid = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe { GetSecurityDescriptorOwner(sd.0, &mut sid, &mut defaulted) },
            0
        );
        assert!(!sid.is_null());
        sid
    };
    let admin = synthetic("O:LA");
    let regular = synthetic("O:S-1-5-21-1326781838-1725453237-3268527573-1001");
    let level = synthetic("O:ME");
    let package = synthetic("O:S-1-15-2-1-2-3-4-5-6-7");
    let check = |ace: &str, user: &Descriptor, app: Option<&Descriptor>| {
        let sd = synthetic(&format!("D:P{ace}S:(ML;;NW;;;ME)"));
        // Each owner points into its borrowed descriptor.
        unsafe {
            exact_descriptor(
                &sd,
                owner(user),
                app.map_or(null_mut(), owner),
                owner(&level),
            )
        }
    };
    for user in [&admin, &regular] {
        let ace = format!("(A;;FA;;;{})", unsafe { sid_string(owner(user)) });
        assert!(check(&ace, user, None));
        assert!(!check("(A;;FA;;;WD)", user, None));
        assert!(!check(&ace, user, Some(&package)));
        let both = format!("{ace}(A;;FA;;;S-1-15-2-1-2-3-4-5-6-7)");
        assert!(check(&both, user, Some(&package)));
        assert!(!check(&both, user, None));
    }
    assert!(check("(A;;FA;;;LA)", &admin, None));
    assert!(!check("(A;;FA;;;LA)", &regular, None));
}
