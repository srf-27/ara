use std::{
    fs, io,
    mem::size_of_val,
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree},
    Security::{
        Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT},
        *,
    },
    Storage::FileSystem::{CreateDirectoryW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT},
    System::{
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

pub(super) fn private_directory(dir: &Path, fresh: bool) -> io::Result<()> {
    let mut path: Vec<u16> = dir.as_os_str().encode_wide().collect();
    if path.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    path.push(0);
    let mut user = [0usize; 32];
    let mut acl = [0u32; 32];
    let mut token = ptr::null_mut();
    let flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    // SAFETY: aligned buffers outlive the descriptor and SID. Windows checks each buffer length.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut needed = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut needed,
        );
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut sd = SECURITY_DESCRIPTOR::default();
        let sd_ptr = ptr::from_mut(&mut sd).cast();
        let acl_ptr = acl.as_mut_ptr().cast();
        if InitializeAcl(acl_ptr, size_of_val(&acl) as u32, ACL_REVISION) == 0
            || AddAccessAllowedAceEx(acl_ptr, ACL_REVISION, flags, FILE_ALL_ACCESS, sid) == 0
            || InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) == 0
            || SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) == 0
            || SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };
        if CreateDirectoryW(path.as_ptr(), &attrs) == 0 {
            let err = io::Error::last_os_error();
            if fresh || err.kind() != io::ErrorKind::AlreadyExists {
                return Err(err);
            }
        }

        // Never change permissions on a caller-supplied path. Verify the actual filesystem ACL.
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut actual = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut actual,
            ptr::null_mut(),
            &mut descriptor,
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let mut control = 0;
        let mut revision = 0;
        let mut ace = ptr::null_mut();
        let valid = !actual.is_null()
            && (*actual).AceCount == 1
            && GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) != 0
            && control & SE_DACL_PROTECTED != 0
            && GetAce(actual, 0, &mut ace) != 0
            && {
                let access = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                access.Header.AceType as u32 == ACCESS_ALLOWED_ACE_TYPE
                    && access.Header.AceFlags as u32 == flags
                    && access.Mask == FILE_ALL_ACCESS
                    && EqualSid(ptr::addr_of!(access.SidStart).cast_mut().cast(), sid) != 0
            };
        LocalFree(descriptor);
        if !valid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

#[test]
fn staging_rejects_inherited_acl_and_existing_name() {
    let root = std::env::temp_dir().join(super::random_hex_16().unwrap());
    fs::create_dir(&root).unwrap();
    assert!(private_directory(&root, false).is_err());
    let dir = super::create_private_staging_dir(&root.join("ara.exe"), "client").unwrap();
    assert_eq!(dir.parent(), Some(root.as_path()));
    private_directory(&dir, false).unwrap();
    assert!(private_directory(&dir, true).is_err());
    fs::remove_dir(dir).unwrap();
    fs::remove_dir(root).unwrap();
}
