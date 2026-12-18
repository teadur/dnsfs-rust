use fuser::FileAttr;

/// Returned by `data()`/`contents()` for inode kinds that have none.
static EMPTY_DATA: Vec<u8> = Vec::new();
static EMPTY_CONTENTS: Vec<u64> = Vec::new();

#[derive(Debug,Clone,PartialEq)]
pub struct FileInode {
    pub inode_num: u64,
    pub attrs: FileAttr,
    pub path: String,
    pub data: Vec<u8>, //Should be base64 encoded
    pub num_links: u32,
    pub name: String,
    pub parent: u64,
}

#[derive(Debug,Clone,PartialEq)]
pub struct LinkInode {
    pub inode_num: u64,
    pub attrs: FileAttr,
    pub path: String,
    pub name: String,
    pub parent: u64,
    pub num_links: u32,
    /// Literal symlink text as passed to symlink(2); returned verbatim by readlink.
    pub target_path: String,
}

#[derive(Debug,Clone,PartialEq)]
pub struct DirectoryInode {
    pub inode_num: u64,
    pub attrs: FileAttr,
    pub path: String,
    pub contents: Vec<u64>, //List of inode numbers of contents
    pub num_links: u32,
    pub parent: u64,
    pub name: String,
}

#[derive(Debug,Clone,PartialEq)]
pub enum Inode {
    FileInode(FileInode),
    DirectoryInode(DirectoryInode),
    LinkInode(LinkInode),
}

pub trait InodeTrait {
    fn inode_num(&self) -> u64;
    fn attrs(&self) -> &FileAttr;
    fn path(&self) -> &String;
    fn data(&self) -> &Vec<u8>;
    #[allow(dead_code)]
    fn parent(&self) -> u64;
    fn name(&self) -> &String;
    fn contents(&self) -> &Vec<u64>;
    fn set_attrs(&mut self, _: FileAttr);
    #[allow(dead_code)]
    fn set_path(&mut self, _: String);
    #[allow(dead_code)]
    fn set_inode_num(&mut self, _: u64);
    fn set_parent(&mut self, _:u64);
    fn set_data(&mut self, _: Vec<u8>);
    fn set_name(&mut self, _: String);
    fn set_contents(&mut self, _: Vec<u64>);
    fn set_symlink_data(&mut self, _: String);
    fn write_data(&mut self, _: &[u8], _: usize);
}

impl InodeTrait for Inode {
    fn inode_num(&self) -> u64 {
        match self {
            Inode::FileInode(ref a) => return a.inode_num.clone(),
            Inode::DirectoryInode(ref b) => return b.inode_num.clone(),
            Inode::LinkInode(ref c) => return c.inode_num.clone(),
        };
    }

    fn attrs(&self) -> &FileAttr {
        match self {
            Inode::FileInode(ref a) => return &a.attrs,
            Inode::DirectoryInode(ref b) => return &b.attrs,
            Inode::LinkInode(ref c) => return &c.attrs,
        };
    }

    fn path(&self) -> &String {
        match self {
            Inode::FileInode(ref a) => return &a.path,
            Inode::DirectoryInode(ref b) => return &b.path,
            Inode::LinkInode(ref c) => return &c.path,
        };
    }

    fn data(&self) -> &Vec<u8> {
        match self {
            Inode::FileInode(ref a) => return &a.data,
            Inode::DirectoryInode(_) | Inode::LinkInode(_) => return &EMPTY_DATA,
        };
    }

    fn parent(&self) -> u64 {
        match self {
            Inode::FileInode(ref a) => return a.parent.clone(),
            Inode::DirectoryInode(ref b) => return b.parent.clone(),
            Inode::LinkInode(ref c) => return c.parent.clone(),
        };
    }

    fn name(&self) -> &String {
        match self {
            Inode::FileInode(ref a) => return &a.name,
            Inode::DirectoryInode(ref b) => return &b.name,
            Inode::LinkInode(ref c) => return &c.name,
        };
    }

    fn contents(&self) -> &Vec<u64> {
        match self {
            Inode::DirectoryInode(ref b) => return &b.contents,
            Inode::FileInode(_) | Inode::LinkInode(_) => return &EMPTY_CONTENTS,
        }
    }

    fn set_attrs(&mut self, attrs: FileAttr) {
        match self {
            Inode::FileInode(ref mut a) =>  a.attrs = attrs,
            Inode::DirectoryInode(ref mut b) =>  b.attrs = attrs,
            Inode::LinkInode(ref mut c) => c.attrs = attrs,
        };
    }

    fn set_path(&mut self, path: String) {
        match self {
            Inode::FileInode(ref mut a) =>  a.path = path,
            Inode::DirectoryInode(ref mut b) =>  b.path = path,
            Inode::LinkInode(ref mut c) => c.path = path,
        };
    }

    fn set_inode_num(&mut self, ino: u64) {
        match self {
            Inode::FileInode(ref mut a) =>  {
                a.inode_num = ino.clone();
                a.attrs.ino = ino.clone();
            },
            Inode::DirectoryInode(ref mut b) =>  {
                b.inode_num = ino.clone();
                b.attrs.ino = ino.clone();
            },
            Inode::LinkInode(ref mut c) => {
                c.inode_num = ino.clone();
                c.attrs.ino = ino.clone();
            },
        };
    }

    fn set_parent(&mut self, parent: u64) {
        match self {
            Inode::FileInode(ref mut a) =>  a.parent = parent,
            Inode::DirectoryInode(ref mut b) =>  b.parent = parent,
            Inode::LinkInode(ref mut c) => c.parent = parent,
        };
    }

    fn set_name(&mut self, name: String) {
        match self {
            Inode::FileInode(ref mut a) =>  a.name = name,
            Inode::DirectoryInode(ref mut b) => b.name = name,
            Inode::LinkInode(ref mut c) => c.name = name,
        };
    }

    fn set_data(&mut self, data: Vec<u8>) {
        match self {
            Inode::FileInode(ref mut a) =>  a.data = data.clone(),
            Inode::DirectoryInode(_) => todo!(),
            Inode::LinkInode(_) => todo!(),
        };
    }

    fn write_data(&mut self, data: &[u8], offset: usize) {
        match self {
            Inode::FileInode(ref mut a) =>  a.data.splice(offset.., data.iter().copied()),
            Inode::DirectoryInode(_) => todo!(),
            Inode::LinkInode(_) => todo!(),
        };
    }

    fn set_contents(&mut self, data: Vec<u64>) {
        match self {
            Inode::FileInode(_) =>  todo!(),
            Inode::DirectoryInode(ref mut a) => a.contents = data.clone(),
            Inode::LinkInode(_) => todo!(),
        };
    }

    fn set_symlink_data(&mut self, path: String) {
        match self {
            Inode::FileInode(_) => todo!(),
            Inode::DirectoryInode(_) => todo!(),
            Inode::LinkInode(ref mut c) => c.target_path = path.to_string(),
        };
    }
}

