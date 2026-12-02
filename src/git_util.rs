//! Contains helpers for wrangling git2.
//!
//! A good source of ideas for how we should be interacting with Git is
//! contained in Cargo's `git/utils.rs`:
//! https://github.com/rust-lang/cargo/blob/master/src/cargo/sources/git/utils.rs

use std::io;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{bail, format_err, Context};
use git2::build::RepoBuilder;
use git2::{
    Cred, CredentialType, FetchOptions, RemoteCallbacks, Repository, RepositoryInitOptions,
};
use url::Url;
use walkdir::WalkDir;

/// Based roughly on Cargo's approach to handling authentication, but very pared
/// down.
///
/// https://github.com/rust-lang/cargo/blob/79b397d72c557eb6444a2ba0dc00a211a226a35a/src/cargo/sources/git/utils.rs#L588
fn make_credentials_callback(
    access_token: Option<String>,
    config: &git2::Config,
) -> impl (FnMut(&str, Option<&str>, CredentialType) -> Result<Cred, git2::Error>) + '_ {
    let mut cred_helper_tried = false;
    let mut token_tried = false;

    move |url, username, allowed_types| {
        if allowed_types.contains(CredentialType::USER_PASS_PLAINTEXT) {
            if let Some(token) = &access_token {
                if !token_tried {
                    token_tried = true;
                    return Cred::userpass_plaintext(&token, "");
                }
            } else {
                if !cred_helper_tried {
                    cred_helper_tried = true;
                    return Cred::credential_helper(config, url, username);
                }
            }
        }

        if allowed_types.contains(CredentialType::DEFAULT) {
            return Cred::default();
        }

        Err(git2::Error::from_str("no authentication available"))
    }
}

/// We want to use a mock repo in tests but we don't want have to manually initialise it
/// or manage commiting new files. This method will ensure the test repo is a valid git repo
/// with all files commited to the main branch. Typically test-registries/primary-registry/index.
pub fn init_test_repo(path: &Path) -> anyhow::Result<()> {
    // If tests previous ran then this may already be a repo however we want to start fresh
    if path.join(".git").exists() {
        fs_err::remove_dir_all(path.join(".git"))?;
    }

    let repository = Repository::init_opts(
        path,
        RepositoryInitOptions::new().initial_head("refs/heads/main"),
    )?;
    let mut git_index = repository.index()?;

    for entry in WalkDir::new(path).min_depth(1) {
        let entry = entry?;
        let relative_path = entry.path().strip_prefix(path)?;

        if !relative_path.starts_with(".git") && entry.file_type().is_file() {
            // git add $file
            git_index.add_path(relative_path)?;
        }
    }

    // git commit -m "..."
    let sig = git2::Signature::now("PackageUser", "PackageUser@localhost")?;
    let tree = repository.find_tree(git_index.write_tree()?)?;

    repository.commit(
        Some("HEAD"),
        &sig,
        &sig,
        "Commit all files in test repo",
        &tree,
        &[],
    )?;

    Ok(())
}

pub fn open_or_clone(
    access_token: Option<String>,
    url: &Url,
    path: &Path,
) -> anyhow::Result<Repository> {
    let repo = match Repository::open(path) {
        Ok(repo) => repo,
        Err(_) => {
            if let Err(err) = fs_err::remove_dir_all(path) {
                // If we were unable to remove the directory because it
                // wasn't found, that's fine! We didn't want it here
                // anyways.
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err.into());
                }
            }

            fs_err::create_dir_all(path)?;
            clone(access_token, url, path)
                .with_context(|| format!("Error cloning Git repository {}", url))?
        }
    };

    Ok(repo)
}

pub fn clone(access_token: Option<String>, url: &Url, into: &Path) -> anyhow::Result<Repository> {
    let git_config = git2::Config::open_default()?;

    let mut callbacks = RemoteCallbacks::new();
    callbacks.credentials(make_credentials_callback(access_token, &git_config));

    let mut fetch_options = FetchOptions::new();
    fetch_options.remote_callbacks(callbacks);

    let mut builder = RepoBuilder::new();
    builder.fetch_options(fetch_options);

    let repo = builder.clone(url.as_str(), into)?;
    Ok(repo)
}

pub fn commit_and_push(
    repository: &Repository,
    access_token: Option<String>,
    message: &str,
    index_path: &Path,
    modified_file: &Path,
) -> anyhow::Result<()> {
    let git_config = git2::Config::open_default()?;

    // libgit2 only accepts a relative path
    let relative_path = modified_file.strip_prefix(&index_path).with_context(|| {
        format!(
            "Path {} was not relative to package path {}",
            modified_file.display(),
            index_path.display()
        )
    })?;

    // git add $file
    let mut index = repository.index()?;
    index.add_path(relative_path)?;
    index.write()?;
    let tree_id = index.write_tree()?;
    let tree = repository.find_tree(tree_id)?;

    // git commit -m "..."
    let head = repository.head()?;
    let parent = repository.find_commit(head.target().unwrap())?;
    let sig = git2::Signature::now("PackageUser", "PackageUser@localhost")?;
    repository.commit(Some("HEAD"), &sig, &sig, &message, &tree, &[&parent])?;

    // git push
    let mut ref_status = Ok(());
    let mut callback_called = false;
    {
        let mut origin = repository.find_remote("origin")?;
        let mut callbacks = RemoteCallbacks::new();
        callbacks.credentials(make_credentials_callback(access_token, &git_config));
        callbacks.push_update_reference(|refname, status| {
            assert_eq!(refname, "refs/heads/main");
            if let Some(s) = status {
                ref_status = Err(format_err!("failed to push a ref: {}", s))
            }
            callback_called = true;
            Ok(())
        });
        let mut opts = git2::PushOptions::new();
        opts.remote_callbacks(callbacks);
        origin.push(&["refs/heads/main"], Some(&mut opts))?;
    }

    if !callback_called {
        bail!("update_reference callback was not called");
    }

    ref_status
}

fn retry_index_lock<T>(
    operation: &str,
    mut action: impl FnMut() -> Result<T, git2::Error>,
    mut wait: impl FnMut(Duration),
) -> Result<T, git2::Error> {
    const ATTEMPTS: u32 = 5;
    let mut attempt = 1;

    loop {
        match action() {
            Err(error) if error.code() == git2::ErrorCode::Locked && attempt < ATTEMPTS => {
                let delay = Duration::from_secs(1 << (attempt - 1));
                log::warn!(
                    "The package index is locked while trying to {}. Retrying in {} {} (attempt {} of {}).",
                    operation,
                    delay.as_secs(),
                    if delay.as_secs() == 1 { "second" } else { "seconds" },
                    attempt + 1,
                    ATTEMPTS,
                );
                wait(delay);
                attempt += 1;
            }
            result => return result,
        }
    }
}

pub fn update_index(access_token: Option<String>, repository: &Repository) -> anyhow::Result<()> {
    update_index_with_wait(access_token, repository, thread::sleep)
}

fn update_index_with_wait(
    access_token: Option<String>,
    repository: &Repository,
    mut wait: impl FnMut(Duration),
) -> anyhow::Result<()> {
    let git_config = git2::Config::open_default()?;

    retry_index_lock(
        "fetch updates",
        || {
            let mut callbacks = RemoteCallbacks::new();
            callbacks.credentials(make_credentials_callback(access_token.clone(), &git_config));

            let mut fetch_options = FetchOptions::new();
            fetch_options.remote_callbacks(callbacks);

            repository
                .find_remote("origin")?
                .fetch(&["main"], Some(&mut fetch_options), None)
        },
        &mut wait,
    )
    .with_context(|| format!("could not fetch Git repository"))?;

    // "git reset --hard" to the latest commit in the remote repo
    retry_index_lock(
        "reset to the fetched commit",
        || {
            let mut options = git2::build::CheckoutBuilder::new();
            options.force();
            let commit = repository.find_reference("FETCH_HEAD")?.peel_to_commit()?;
            repository.reset(
                &commit.into_object(),
                git2::ResetType::Hard,
                Some(&mut options),
            )
        },
        &mut wait,
    )
    .with_context(|| format!("could not reset git repo to fetch_head"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use git2::{Error, ErrorClass, ErrorCode};

    fn locked_error(message: &str) -> Error {
        Error::new(ErrorCode::Locked, ErrorClass::Index, message)
    }

    #[test]
    fn retries_index_locks_until_success() {
        let mut attempts = 0;
        let mut delays = Vec::new();
        let result = retry_index_lock(
            "reset",
            || {
                attempts += 1;
                if attempts < 5 {
                    Err(locked_error("held index lock"))
                } else {
                    Ok("updated")
                }
            },
            |delay| delays.push(delay.as_secs()),
        );

        assert_eq!(result.unwrap(), "updated");
        assert_eq!(attempts, 5);
        assert_eq!(delays, [1, 2, 4, 8]);
    }

    #[test]
    fn returns_final_lock_error_when_attempts_are_exhausted() {
        let mut attempts = 0;
        let mut delays = Vec::new();
        let result: Result<(), Error> = retry_index_lock(
            "reset",
            || {
                attempts += 1;
                Err(locked_error(&format!("lock error {}", attempts)))
            },
            |delay| delays.push(delay.as_secs()),
        );

        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Locked);
        assert_eq!(error.class(), ErrorClass::Index);
        assert_eq!(error.message(), "lock error 5");
        assert_eq!(attempts, 5);
        assert_eq!(delays, [1, 2, 4, 8]);
    }

    #[test]
    fn does_not_wait_on_immediate_success() {
        let result = retry_index_lock("fetch", || Ok(42), |_| panic!("Unexpected wait."));
        assert_eq!(result.unwrap(), 42);
    }

    #[test]
    fn does_not_retry_unrelated_errors() {
        let mut attempts = 0;
        let result: Result<(), Error> = retry_index_lock(
            "fetch",
            || {
                attempts += 1;
                Err(Error::new(
                    ErrorCode::Auth,
                    ErrorClass::Net,
                    "authentication failed",
                ))
            },
            |_| panic!("Unexpected wait."),
        );

        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Auth);
        assert_eq!(error.message(), "authentication failed");
        assert_eq!(attempts, 1);
    }

    #[test]
    fn handles_index_lock_contention_without_removing_locks() {
        let directory = tempfile::tempdir().unwrap();
        let remote_path = directory.path().join("remote");
        fs_err::create_dir(&remote_path).unwrap();
        fs_err::write(remote_path.join("package"), "original").unwrap();
        init_test_repo(&remote_path).unwrap();
        let remote = Repository::open(&remote_path).unwrap();
        let checkout = Repository::clone(
            remote_path.to_str().unwrap(),
            directory.path().join("checkout"),
        )
        .unwrap();

        fs_err::write(remote_path.join("package"), "updated").unwrap();
        let mut index = remote.index().unwrap();
        index.add_path(Path::new("package")).unwrap();
        index.write().unwrap();
        let tree = remote.find_tree(index.write_tree().unwrap()).unwrap();
        let parent = remote.head().unwrap().peel_to_commit().unwrap();
        let signature = git2::Signature::now("Test", "test@example.com").unwrap();
        let expected = remote
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "Update package",
                &tree,
                &[&parent],
            )
            .unwrap();

        let lock_path = checkout.path().join("index.lock");
        let lock = fs_err::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .unwrap();
        let mut delays = Vec::new();
        let error = update_index_with_wait(None, &checkout, |delay| delays.push(delay.as_secs()))
            .unwrap_err();
        assert_eq!(delays, [1, 2, 4, 8]);
        assert_eq!(error.to_string(), "could not reset git repo to fetch_head");
        assert_eq!(
            error.downcast_ref::<Error>().unwrap().code(),
            ErrorCode::Locked
        );
        assert!(lock_path.exists());

        let mut lock = Some(lock);
        delays.clear();
        update_index_with_wait(None, &checkout, |delay| {
            delays.push(delay.as_secs());
            drop(lock.take().expect("The index should retry only once."));
            fs_err::remove_file(&lock_path).unwrap();
        })
        .unwrap();

        assert_eq!(delays, [1]);
        assert_eq!(checkout.head().unwrap().target(), Some(expected));
        assert_eq!(
            fs_err::read_to_string(checkout.workdir().unwrap().join("package")).unwrap(),
            "updated"
        );
    }
}
