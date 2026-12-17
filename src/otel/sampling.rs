//! Head-sampling nginx-профиля: истина только при итоговом `on` или `1`.

/// `Ok("on")`/`Ok("1")` → true; любое другое значение и ошибка раскрытия — false.
pub fn sampled(value: Result<&str, ()>) -> bool {
    matches!(value, Ok("on" | "1"))
}
