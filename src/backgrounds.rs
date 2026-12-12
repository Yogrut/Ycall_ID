#[derive(Clone, Copy)]
pub enum Page {
    Login,
    Home,
}
impl Page {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "login" => Some(Self::Login),
            "home" => Some(Self::Home),
            _ => None,
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Self::Login => "background-login",
            Self::Home => "background-home",
        }
    }
}
