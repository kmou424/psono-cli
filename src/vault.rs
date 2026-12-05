use std::{collections::HashSet, io::Write};

use anyhow::{Context, ensure};
use rand_core::{OsRng, RngCore};
use reqwest::Method;
use serde::Deserialize;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    client::{Client, Parent},
    crypto::{self, Key},
    datastore::{self, Folder, Item, Tree},
    entry::{Data, Kind, Patch},
    error::Error,
};

struct Container {
    id: String,
    key: Key,
    tree: Tree,
    original: [u8; 32],
}

impl Container {
    fn new(id: String, key: Key, tree: Tree) -> Result<Self, Error> {
        let original = fingerprint(&tree)?;
        Ok(Self {
            id,
            key,
            tree,
            original,
        })
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Location {
    owner: usize,
    folders: Vec<usize>,
}

impl Location {
    fn child(&self, index: usize) -> Self {
        let mut location = self.clone();
        location.folders.push(index);
        location
    }
}

struct ItemLocation {
    folder: Location,
    index: usize,
}

impl ItemLocation {
    fn item<'a>(&self, vault: &'a Vault<'_>) -> &'a Item {
        &vault.tree(&self.folder).items[self.index]
    }
}

pub struct Vault<'a> {
    client: &'a Client,
    containers: Vec<Container>,
}

#[derive(Serialize)]
pub struct Change {
    pub secret_id: String,
}

impl<'a> Vault<'a> {
    pub fn load_default(client: &'a Client) -> Result<Self, Error> {
        let (id, key, tree) = client.default_datastore()?;
        Ok(Self {
            client,
            containers: vec![Container::new(id, key, tree)?],
        })
    }

    pub fn load(client: &'a Client) -> anyhow::Result<Self> {
        let mut vault = Self::load_default(client)?;
        vault.load_shares(&Location::default(), &mut HashSet::new(), 0)?;
        Ok(vault)
    }

    fn find_share_pointer(&self, id: &str) -> Result<Option<&Folder>, Error> {
        fn find<'a>(tree: &'a Tree, id: &str, depth: usize) -> Result<Option<&'a Folder>, Error> {
            if depth > 128 {
                return Err(Error::TreeDepth);
            }
            for folder in tree.folders.iter().filter(|folder| !folder.deleted) {
                if folder.share_id.as_deref() == Some(id) {
                    return Ok(Some(folder));
                }
                if let Some(found) = find(&folder.tree, id, depth + 1)? {
                    return Ok(Some(found));
                }
            }
            Ok(None)
        }
        find(&self.containers[0].tree, id, 0)
    }

    pub fn has_share_mount(&self, id: &str) -> Result<bool, Error> {
        Ok(self.find_share_pointer(id)?.is_some())
    }

    pub fn share_pointer(&self, id: &str) -> anyhow::Result<Option<(&str, Key)>> {
        self.find_share_pointer(id)?
            .map(|folder| {
                let key = folder
                    .share_secret_key
                    .as_deref()
                    .context("share secret key is unavailable")?;
                Ok((folder.name.as_str(), crypto::key(key, "share secret key")?))
            })
            .transpose()
    }

    pub fn create_share(&mut self, target: &str) -> anyhow::Result<String> {
        #[derive(Deserialize)]
        struct Created {
            share_id: String,
        }
        let names = path(target)?;
        let (name, parents) = names
            .split_last()
            .context("cannot share the datastore root")?;
        let parent = self.folder(parents)?;
        let tree = self.tree(&parent);
        let folder = self.find_folder(&parent, name)?;
        let mut items = tree
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| !item.deleted && &item.name == name);
        let item = items.next();
        ensure!(
            items.next().is_none() && !(folder.is_some() && item.is_some()),
            "share target is ambiguous"
        );
        let share_key = crypto::random_key()?;
        let mut links = HashSet::new();
        let (id, link, mut payload) = if let Some(index) = folder {
            let folder = &tree.folders[index];
            ensure!(folder.share_id.is_none(), "target is already a share");
            let mut payload = folder.tree.clone();
            prune_deleted(&mut payload, 0)?;
            collect_links(&payload, &mut links)?;
            let id = text(&folder.tree.extra, "id")
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .map_or_else(uuid, Ok)?;
            let link = text(&folder.tree.extra, "link_id")
                .filter(|value| !value.is_empty())
                .unwrap_or(&id)
                .to_owned();
            (id, link, payload)
        } else if let Some((_, item)) = item {
            let link = link_id(item).context("entry link ID is required to share an item")?;
            ensure!(
                item.secret_id.is_some() && !item.kind.is_empty(),
                "target is not a shareable entry"
            );
            links.insert(link.to_owned());
            let payload = Tree {
                items: vec![item.clone()],
                extra: Data::from_iter([("type".to_owned(), json!(item.kind))]),
                ..Tree::default()
            };
            let id = text(&item.extra, "id")
                .filter(|value| !value.is_empty())
                .unwrap_or(link);
            (id.to_owned(), link.to_owned(), payload)
        } else {
            return Err(Error::NotFound.into());
        };
        payload.sync_share_index()?;
        let data = datastore::seal(&share_key, &payload)?;
        let item_index = item.map(|(index, _)| index);
        let key_hex = Zeroizing::new(hex::encode(*share_key));
        let key = crypto::encrypt(&self.client.user_key, key_hex.as_bytes())?;
        self.check_current(0)?;
        let created: Created = self
            .client
            .write(
                Method::POST,
                &["share"],
                &json!({
                    "link_id": link,
                    "data": data.text, "data_nonce": data.nonce,
                    "parent_datastore_id": self.containers[0].id,
                    "key": key.text, "key_nonce": key.nonce, "key_type": "symmetric",
                }),
                "create share",
            )
            .context("share creation could not be confirmed; inspect shares before retrying")?;
        let mut links: Vec<_> = links.into_iter().collect();
        links.sort_unstable();
        let failures: Vec<_> = links
            .into_iter()
            .filter_map(|link| {
                self.client
                    .move_link(&link, Parent::Share(&created.share_id))
                    .err()
                    .map(|error| format!("{link:?}: {error}"))
            })
            .collect();
        ensure!(
            failures.is_empty(),
            "share {:?} was created, but link migration failed for {}; inspect this share and its links before retrying",
            created.share_id,
            failures.join("; ")
        );
        let pointer = share_pointer(id, name, &created.share_id, key_hex);
        let owner = self.tree_mut(&parent);
        if let Some(index) = folder {
            owner.folders[index] = pointer;
        } else if let Some(index) = item_index {
            owner.items.remove(index);
            owner.folders.push(pointer);
        }
        self.save(0).with_context(|| format!(
            "share {:?} was created and its links migrated, but its datastore pointer could not be saved; inspect before retrying",
            created.share_id
        ))?;
        Ok(created.share_id)
    }

    pub fn prepare_share_mount(&mut self, name: &str, id: &str, key: &Key) -> anyhow::Result<()> {
        ensure!(
            valid_segment(name),
            "invalid mount name; supply --mount with a folder name"
        );
        let root = Location::default();
        ensure!(
            self.find_folder(&root, name)?.is_none()
                && !self
                    .tree(&root)
                    .items
                    .iter()
                    .any(|item| !item.deleted && item.name == name),
            "mount name already exists"
        );
        self.check_current(0)?;
        self.tree_mut(&root).folders.push(share_pointer(
            uuid()?,
            name,
            id,
            Zeroizing::new(hex::encode(**key)),
        ));
        Ok(())
    }

    pub fn save_share_mount(&mut self) -> Result<(), Error> {
        self.save(0)
    }

    fn load_shares(
        &mut self,
        location: &Location,
        active: &mut HashSet<usize>,
        depth: usize,
    ) -> anyhow::Result<()> {
        ensure!(depth <= 128, Error::TreeDepth);
        for index in 0..self.tree(location).folders.len() {
            let folder = &self.tree(location).folders[index];
            if folder.deleted {
                continue;
            }
            let share = folder.share_id.clone().zip(folder.share_secret_key.clone());
            self.load_shares(&location.child(index), active, depth + 1)?;
            if let Some((id, key)) = share {
                let owner = if let Some(owner) = self.share_owner(&id) {
                    owner
                } else {
                    let key = crypto::key(&key, "share secret key")?;
                    let tree = self.client.share_tree(&id, &key)?;
                    self.containers.push(Container::new(id, key, tree)?);
                    self.containers.len() - 1
                };
                ensure!(active.insert(owner), Error::ShareCycle);
                self.load_shares(
                    &Location {
                        owner,
                        folders: vec![],
                    },
                    active,
                    depth + 1,
                )?;
                active.remove(&owner);
            }
        }
        Ok(())
    }

    fn share_owner(&self, id: &str) -> Option<usize> {
        self.containers
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(index, container)| (container.id == id).then_some(index))
    }

    fn share_root(&self, folder: &Folder) -> Option<Location> {
        folder
            .share_id
            .as_deref()
            .zip(folder.share_secret_key.as_ref())
            .and_then(|(id, _)| self.share_owner(id))
            .map(|owner| Location {
                owner,
                folders: vec![],
            })
    }

    fn tree(&self, location: &Location) -> &Tree {
        let mut tree = &self.containers[location.owner].tree;
        for &index in &location.folders {
            tree = &tree.folders[index].tree;
        }
        tree
    }

    fn tree_mut(&mut self, location: &Location) -> &mut Tree {
        let mut tree = &mut self.containers[location.owner].tree;
        for &index in &location.folders {
            tree = &mut tree.folders[index].tree;
        }
        tree
    }

    fn parent(&self, owner: usize) -> Parent<'_> {
        let id = &self.containers[owner].id;
        if owner == 0 {
            Parent::Datastore(id)
        } else {
            Parent::Share(id)
        }
    }

    fn save(&mut self, owner: usize) -> Result<(), Error> {
        self.containers[owner].tree.sync_share_index()?;
        let container = &self.containers[owner];
        let encrypted = datastore::seal(&container.key, &container.tree)?;
        let updated = fingerprint(&container.tree)?;
        self.check_current(owner)?;
        self.client.save_tree(self.parent(owner), encrypted)?;
        self.containers[owner].original = updated;
        Ok(())
    }

    fn check_current(&self, owner: usize) -> Result<(), Error> {
        let container = &self.containers[owner];
        let tree = if owner == 0 {
            let (key, tree) = self.client.datastore_tree(&container.id)?;
            if key != container.key {
                return Err(Error::TreeChanged);
            }
            tree
        } else {
            self.client.share_tree(&container.id, &container.key)?
        };
        if fingerprint(&tree)? != container.original {
            return Err(Error::TreeChanged);
        }
        Ok(())
    }

    fn find_folder(&self, location: &Location, name: &str) -> anyhow::Result<Option<usize>> {
        let mut matches = self
            .tree(location)
            .folders
            .iter()
            .enumerate()
            .filter(|(_, folder)| !folder.deleted && folder.name == name);
        let first = matches.next().map(|(index, _)| index);
        ensure!(matches.next().is_none(), "folder path is ambiguous");
        Ok(first)
    }

    fn enter(&self, location: &Location, index: usize) -> anyhow::Result<Location> {
        let folder = &self.tree(location).folders[index];
        if folder.share_id.is_some() {
            self.share_root(folder).context("share data is unavailable")
        } else {
            Ok(location.child(index))
        }
    }

    fn folder(&self, names: &[&str]) -> anyhow::Result<Location> {
        let mut location = Location::default();
        for name in names {
            let index = self
                .find_folder(&location, name)?
                .context("folder not found")?;
            location = self.enter(&location, index)?;
        }
        Ok(location)
    }

    fn collect_items(
        &self,
        location: &Location,
        seen: &mut HashSet<usize>,
        items: &mut Vec<ItemLocation>,
    ) {
        let tree = self.tree(location);
        items.extend(
            tree.items
                .iter()
                .enumerate()
                .filter(|(_, item)| item.secret_id.is_some())
                .map(|(index, _)| ItemLocation {
                    folder: location.clone(),
                    index,
                }),
        );
        for (index, folder) in tree
            .folders
            .iter()
            .enumerate()
            .filter(|(_, folder)| !folder.deleted)
        {
            self.collect_items(&location.child(index), seen, items);
            if let Some(root) = self.share_root(folder)
                && seen.insert(root.owner)
            {
                self.collect_items(&root, seen, items);
            }
        }
    }

    fn item(&self, target: &str, deleted: Option<bool>) -> anyhow::Result<ItemLocation> {
        let mut items = Vec::new();
        self.collect_items(&Location::default(), &mut HashSet::new(), &mut items);
        if items
            .iter()
            .any(|location| location.item(self).secret_id.as_deref() == Some(target))
        {
            items.retain(|location| location.item(self).secret_id.as_deref() == Some(target));
        } else {
            let name = target.to_lowercase();
            items.retain(|location| location.item(self).name.to_lowercase() == name);
        }
        items.retain(|location| deleted.is_none_or(|flag| location.item(self).deleted == flag));
        match items.len() {
            0 => Err(Error::NotFound.into()),
            1 => Ok(items.pop().unwrap()),
            _ => Err(Error::Ambiguous(
                items
                    .iter()
                    .filter_map(|location| location.item(self).secret_id.as_ref())
                    .map(|id| format!("  {id:?}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .into()),
        }
    }

    pub fn create(
        &mut self,
        kind: Kind,
        name: &str,
        folder: &str,
        patch: Patch,
    ) -> anyhow::Result<Change> {
        let mut data = Data::new();
        patch.apply(kind, &mut data, Some(name))?;
        self.create_data(kind, name, folder, data)
    }

    pub fn create_data(
        &mut self,
        kind: Kind,
        name: &str,
        folder: &str,
        mut data: Data,
    ) -> anyhow::Result<Change> {
        ensure!(!name.trim().is_empty(), "entry title must not be empty");
        ensure!(
            !matches!(kind, Kind::Passkey),
            "passkey entries are read-only"
        );
        let location = self.folder(&path(folder)?)?;
        data.insert(format!("{}_title", kind.name()), json!(name));
        let link = uuid()?;
        let mut key = Key::new([0; 32]);
        random(&mut *key)?;
        self.check_current(location.owner)?;
        let secret_id = self.client.create_secret(
            datastore::seal(&key, &data)?,
            &link,
            self.parent(location.owner),
        )?;
        self.tree_mut(&location).items.push(Item {
            name: name.to_owned(),
            urlfilter: text(&data, "website_password_urlfilter")
                .unwrap_or_default()
                .to_owned(),
            kind: kind.name().to_owned(),
            secret_id: Some(secret_id.clone()),
            secret_key: Some(Zeroizing::new(hex::encode(*key))),
            extra: Data::from_iter([("id".to_owned(), json!(link))]),
            ..Item::default()
        });
        self.save(location.owner).map_err(|error| {
            anyhow::anyhow!(
                "secret {secret_id:?} was created, but its tree could not be saved: {error}"
            )
        })?;
        Ok(Change { secret_id })
    }

    pub fn missing_folders(&self, input: &str) -> anyhow::Result<Vec<String>> {
        let names = path(input)?;
        let mut location = Location::default();
        for (depth, name) in names.iter().enumerate() {
            match self.find_folder(&location, name)? {
                Some(index) => location = self.enter(&location, index)?,
                None => {
                    return Ok((depth..names.len())
                        .map(|index| names[..=index].join("/"))
                        .collect());
                }
            }
        }
        Ok(Vec::new())
    }

    pub fn visit_matching_secrets(
        &self,
        includes: impl Fn(&str) -> bool,
        mut visit: impl FnMut(&str, &Data),
    ) -> anyhow::Result<()> {
        let mut items = Vec::new();
        self.collect_items(&Location::default(), &mut HashSet::new(), &mut items);
        let mut seen = HashSet::new();
        for item in items.iter().map(|location| location.item(self)) {
            if item.deleted || item.kind == "passkey" || !includes(&item.name) {
                continue;
            }
            if let (Some(id), Some(key)) = (item.secret_id.as_deref(), item.secret_key.as_deref())
                && seen.insert(id)
            {
                let data = self.client.secret_data(id, key)?;
                visit(&item.name, &data);
            }
        }
        Ok(())
    }

    pub fn edit(
        &mut self,
        target: &str,
        name: Option<&str>,
        patch: Patch,
    ) -> anyhow::Result<Change> {
        let location = self.item(target, Some(false))?;
        let item = location.item(self);
        let kind = Kind::parse(&item.kind)?;
        ensure!(
            !matches!(kind, Kind::Passkey),
            "passkey entries are read-only"
        );
        let key = item
            .secret_key
            .as_deref()
            .context("entry secret key is unavailable")?;
        let secret_id = item
            .secret_id
            .clone()
            .context("entry secret ID is unavailable")?;
        let mut data = self.client.secret_data(&secret_id, key)?;
        let changed = patch.apply(kind, &mut data, name)?;
        let title_field = format!("{}_title", kind.name());
        let title = if changed.title {
            text(&data, &title_field).unwrap_or(&item.name)
        } else {
            &item.name
        };
        ensure!(!title.trim().is_empty(), "entry title must not be empty");
        let filter = if changed.urlfilter {
            text(&data, "website_password_urlfilter").unwrap_or(&item.urlfilter)
        } else {
            &item.urlfilter
        };
        let metadata = (title != item.name || filter != item.urlfilter)
            .then(|| (title.to_owned(), filter.to_owned()));
        let key = crypto::key(key, "entry secret key")?;
        self.check_current(location.folder.owner)?;
        self.client
            .update_secret(&secret_id, datastore::seal(&key, &data)?)?;
        if let Some((name, urlfilter)) = metadata {
            let item = &mut self.tree_mut(&location.folder).items[location.index];
            item.name = name;
            item.urlfilter = urlfilter;
            self.save(location.folder.owner).map_err(|error| anyhow::anyhow!(
                "secret {secret_id:?} was updated, but its tree metadata could not be saved: {error}"
            ))?;
        }
        Ok(Change { secret_id })
    }

    pub fn move_item(&mut self, target: &str, to: &str) -> anyhow::Result<()> {
        let source = self.item(target, Some(false))?;
        let dest = self.folder(&path(to)?)?;
        if source.folder == dest {
            return Ok(());
        }
        let across = source.folder.owner != dest.owner;
        if across {
            let item = source.item(self);
            let id = item.secret_id.as_ref();
            ensure!(
                !self
                    .tree(&dest)
                    .items
                    .iter()
                    .any(|other| other.secret_id.as_ref() == id),
                "destination already contains a link to this entry"
            );
            let link =
                link_id(item).context("entry link ID is required to move across containers")?;
            self.check_current(source.folder.owner)?;
            self.check_current(dest.owner)?;
            self.client.move_link(link, self.parent(dest.owner))?;
        }
        let item = self.tree_mut(&source.folder).items.remove(source.index);
        self.tree_mut(&dest).items.push(item);
        if across {
            self.save(dest.owner).map_err(|error| anyhow::anyhow!(
                "link was migrated, but destination tree could not be saved ({error}); inspect both containers before retrying"
            ))?;
            return self.save(source.folder.owner).map_err(|error| anyhow::anyhow!(
                "link and destination tree were updated, but source tree could not be saved ({error}); inspect both containers before retrying"
            ));
        }
        Ok(self.save(dest.owner)?)
    }

    pub fn delete(&mut self, target: &str, permanent: bool) -> anyhow::Result<()> {
        let location = self.item(target, if permanent { None } else { Some(false) })?;
        let item = location.item(self);
        ensure!(item.kind != "passkey", "passkey entries are read-only");
        if permanent {
            let link = link_id(item).context("entry link ID is required for permanent deletion")?;
            self.check_current(location.folder.owner)?;
            match self.client.delete_link(link) {
                Ok(()) | Err(Error::Http(_, reqwest::StatusCode::NOT_FOUND)) => {}
                Err(error) => return Err(error.into()),
            }
            self.tree_mut(&location.folder).items.remove(location.index);
        } else {
            self.tree_mut(&location.folder).items[location.index].deleted = true;
        }
        self.save(location.folder.owner).map_err(|error| {
            if permanent {
                anyhow::anyhow!("secret link is removed, but its tree could not be saved: {error}")
            } else {
                error.into()
            }
        })
    }

    pub fn restore(&mut self, target: &str) -> anyhow::Result<()> {
        let location = self.item(target, Some(true))?;
        ensure!(
            location.item(self).kind != "passkey",
            "passkey entries are read-only"
        );
        self.tree_mut(&location.folder).items[location.index].deleted = false;
        Ok(self.save(location.folder.owner)?)
    }

    pub fn create_folder(&mut self, input: &str) -> anyhow::Result<()> {
        let names = path(input)?;
        ensure!(!names.is_empty(), "cannot create the root folder");
        let mut location = Location::default();
        let mut created = false;
        for name in names {
            let index = if let Some(index) = self.find_folder(&location, name)? {
                index
            } else {
                created = true;
                let folders = &mut self.tree_mut(&location).folders;
                let mut folder = Folder {
                    name: name.to_owned(),
                    ..Folder::default()
                };
                folder.tree.extra.insert("id".to_owned(), json!(uuid()?));
                folders.push(folder);
                folders.len() - 1
            };
            location = self.enter(&location, index)?;
        }
        if created {
            self.save(location.owner)?;
        }
        Ok(())
    }

    fn folder_node(&self, input: &str) -> anyhow::Result<(Location, usize)> {
        let names = path(input)?;
        let (name, parents) = names
            .split_last()
            .context("cannot modify the root folder")?;
        let parent = self.folder(parents)?;
        let index = self
            .find_folder(&parent, name)?
            .context("folder not found")?;
        Ok((parent, index))
    }

    pub fn rename_folder(&mut self, input: &str, name: &str) -> anyhow::Result<()> {
        ensure!(valid_segment(name), "invalid folder name");
        let (parent, index) = self.folder_node(input)?;
        if self.tree(&parent).folders[index].name == name {
            return Ok(());
        }
        ensure!(
            self.find_folder(&parent, name)?.is_none(),
            "destination folder already exists"
        );
        self.tree_mut(&parent).folders[index].name = name.to_owned();
        Ok(self.save(parent.owner)?)
    }

    pub fn move_folder(&mut self, input: &str, to: &str) -> anyhow::Result<()> {
        let (parent, index) = self.folder_node(input)?;
        let dest = self.folder(&path(to)?)?;
        if parent == dest {
            return Ok(());
        }
        ensure!(
            parent.owner == dest.owner,
            "moving folders across datastore/share boundaries is not supported"
        );
        ensure!(
            !dest.folders.starts_with(&parent.child(index).folders),
            "cannot move a folder into itself or its descendants"
        );
        let name = &self.tree(&parent).folders[index].name;
        ensure!(
            self.find_folder(&dest, name)?.is_none(),
            "destination folder already exists"
        );
        self.relocate_folder(&parent, index, &dest);
        Ok(self.save(parent.owner)?)
    }

    fn relocate_folder(&mut self, parent: &Location, index: usize, dest: &Location) {
        let mut dest = dest.clone();
        if dest.folders.starts_with(&parent.folders)
            && let Some(branch) = dest.folders.get_mut(parent.folders.len())
            && *branch > index
        {
            *branch -= 1;
        }
        let folder = self.tree_mut(parent).folders.remove(index);
        self.tree_mut(&dest).folders.push(folder);
    }

    pub fn delete_folder(&mut self, input: &str, recursive: bool) -> anyhow::Result<()> {
        let (parent, index) = self.folder_node(input)?;
        let folders = &mut self.tree_mut(&parent).folders;
        let folder = &mut folders[index];
        ensure!(
            folder.share_id.is_none(),
            "cannot delete a share root with folder delete"
        );
        if folder.tree.items.is_empty() && folder.tree.folders.is_empty() {
            folders.remove(index);
        } else {
            ensure!(
                recursive,
                "folder is not empty; use --recursive to remove it and its contents from the tree"
            );
            // Preserve contained links and share references when removing a subtree.
            folder.deleted = true;
        }
        Ok(self.save(parent.owner)?)
    }

    pub fn entries(&self) -> Result<Vec<datastore::Entry>, Error> {
        datastore::Walker::new(|id: &str, key: &Key| {
            self.share_owner(id)
                .filter(|&owner| self.containers[owner].key == *key)
                .map(|owner| &self.containers[owner].tree)
                .ok_or(Error::Invalid("share data"))
        })
        .collect(&self.containers[0].tree)
    }

    pub fn view(&self, prefix: Option<&str>, depth: Option<usize>) -> Vec<Node> {
        let root = self.view_node("/".to_owned(), String::new(), false, &[Location::default()]);
        Node::filter(vec![root], prefix, depth)
    }

    fn view_node(&self, name: String, path: String, share: bool, locations: &[Location]) -> Node {
        let mut children = Vec::new();
        let mut item_count = 0;
        for location in locations {
            let tree = self.tree(location);
            item_count += tree
                .items
                .iter()
                .filter(|item| !item.deleted && item.secret_id.is_some())
                .count();
            for (index, folder) in tree
                .folders
                .iter()
                .enumerate()
                .filter(|(_, folder)| !folder.deleted)
            {
                let child_path = if path.is_empty() {
                    folder.name.clone()
                } else {
                    format!("{path}/{}", folder.name)
                };
                let mut sources = vec![location.child(index)];
                sources.extend(self.share_root(folder));
                let child = self.view_node(
                    folder.name.clone(),
                    child_path,
                    folder.share_id.is_some(),
                    &sources,
                );
                item_count += child.item_count;
                children.push(child);
            }
        }
        Node {
            name,
            path,
            share,
            item_count,
            children,
        }
    }
}

fn text<'a>(data: &'a Data, field: &str) -> Option<&'a str> {
    data.get(field).and_then(Value::as_str)
}

fn fingerprint(tree: &Tree) -> Result<[u8; 32], Error> {
    let encoded =
        Zeroizing::new(serde_json::to_vec(tree).map_err(|_| Error::Invalid("vault tree"))?);
    Ok(Sha256::digest(&*encoded).into())
}

fn link_id(item: &Item) -> Option<&str> {
    ["link_id", "id"]
        .into_iter()
        .filter_map(|key| text(&item.extra, key))
        .find(|id| !id.trim().is_empty())
}

fn prune_deleted(tree: &mut Tree, depth: usize) -> Result<(), Error> {
    if depth > 128 {
        return Err(Error::TreeDepth);
    }
    tree.items.retain(|item| !item.deleted);
    tree.folders.retain(|folder| !folder.deleted);
    for folder in &mut tree.folders {
        prune_deleted(&mut folder.tree, depth + 1)?;
    }
    Ok(())
}

fn collect_links(tree: &Tree, links: &mut HashSet<String>) -> anyhow::Result<()> {
    for item in tree.items.iter().filter(|item| item.secret_id.is_some()) {
        links.insert(
            link_id(item)
                .context("a descendant entry has no link ID")?
                .to_owned(),
        );
    }
    for folder in &tree.folders {
        collect_links(&folder.tree, links)?;
    }
    Ok(())
}

fn share_pointer(id: String, name: &str, share_id: &str, key: Zeroizing<String>) -> Folder {
    Folder {
        name: name.to_owned(),
        share_id: Some(share_id.to_owned()),
        share_secret_key: Some(key),
        tree: Tree {
            extra: Data::from_iter([("id".to_owned(), json!(id))]),
            ..Tree::default()
        },
        ..Folder::default()
    }
}

pub(crate) fn valid_segment(segment: &str) -> bool {
    !segment.trim().is_empty() && !matches!(segment, "." | "..") && !segment.contains('/')
}

fn path(input: &str) -> anyhow::Result<Vec<&str>> {
    let input = input.trim_matches('/');
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<_> = input.split('/').collect();
    ensure!(names.len() <= 128, Error::TreeDepth);
    ensure!(
        names.iter().all(|name| valid_segment(name)),
        "invalid folder path"
    );
    Ok(names)
}

fn random(bytes: &mut [u8]) -> anyhow::Result<()> {
    OsRng
        .try_fill_bytes(bytes)
        .map_err(|_| anyhow::anyhow!("operating system randomness unavailable"))
}

fn uuid() -> anyhow::Result<String> {
    let mut bytes = [0; 16];
    random(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Node {
    name: String,
    path: String,
    share: bool,
    item_count: usize,
    children: Vec<Node>,
}

impl Node {
    pub fn filter(nodes: Vec<Self>, prefix: Option<&str>, depth: Option<usize>) -> Vec<Self> {
        if prefix.is_none() && depth.is_none() {
            return nodes;
        }
        let prefix = prefix.unwrap_or_default().trim_matches('/');
        let mut roots = Vec::new();
        for node in nodes {
            node.select(prefix, depth.unwrap_or(usize::MAX), &mut roots);
        }
        roots
    }

    fn select(mut self, prefix: &str, depth: usize, roots: &mut Vec<Self>) {
        if self.path.starts_with(prefix) {
            self.limit(depth);
            roots.push(self);
        } else {
            for child in self.children {
                child.select(prefix, depth, roots);
            }
        }
    }

    fn limit(&mut self, depth: usize) {
        if depth == 0 {
            self.children.clear();
        } else {
            for child in &mut self.children {
                child.limit(depth - 1);
            }
        }
    }

    pub fn render(&self, out: &mut impl Write) -> std::io::Result<()> {
        self.render_node(out, "", None)
    }

    fn render_node(
        &self,
        out: &mut impl Write,
        indent: &str,
        last: Option<bool>,
    ) -> std::io::Result<()> {
        let branch = match last {
            None => "",
            Some(true) => "└── ",
            Some(false) => "├── ",
        };
        writeln!(
            out,
            "{indent}{branch}{}{} ({} {})",
            self.name.escape_debug(),
            if self.share { " [share]" } else { "" },
            self.item_count,
            if self.item_count == 1 {
                "item"
            } else {
                "items"
            }
        )?;
        let child_indent = match last {
            None => indent.to_owned(),
            Some(true) => format!("{indent}    "),
            Some(false) => format!("{indent}│   "),
        };
        for (index, child) in self.children.iter().enumerate() {
            child.render_node(out, &child_indent, Some(index + 1 == self.children.len()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_shares_connectors_and_depth_limited_subtree_counts() {
        let client = Client::new(
            crate::client::http_client(true).unwrap(),
            "https://example.com".parse().unwrap(),
            "test-token",
            Key::new([0; 32]),
            Key::new([0; 32]),
        )
        .unwrap();
        let root = serde_json::from_value(json!({"folders": [
            {"name":"Shared","share_id":"share","share_secret_key":"00"},
            {"name":"Local","items":[{"secret_id":"c","deleted":true}]}
        ]}))
        .unwrap();
        let share = serde_json::from_value(json!({"folders":[
            {"name":"Nested","items":[{"secret_id":"a"},{"secret_id":"b","deleted":true}]}
        ]}))
        .unwrap();
        let vault = Vault {
            client: &client,
            containers: vec![
                Container::new("store".to_owned(), Key::new([0; 32]), root).unwrap(),
                Container::new("share".to_owned(), Key::new([0; 32]), share).unwrap(),
            ],
        };
        let mut output = Vec::new();
        vault.view(None, None)[0].render(&mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "/ (1 item)\n├── Shared [share] (1 item)\n│   └── Nested (1 item)\n└── Local (0 items)\n"
        );
        let filtered = vault.view(Some("/Sha"), Some(0));
        assert_eq!(
            serde_json::to_value(filtered).unwrap(),
            json!([{
                "name":"Shared","path":"Shared","share":true,"item_count":1,"children":[]
            }])
        );
    }
}
