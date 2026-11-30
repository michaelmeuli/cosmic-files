use cosmic::iced::Rectangle;
use cosmic::widget;
use std::cell::{Cell, OnceCell};

use crate::item::ChecksumState;
use crate::sequencing::ab1_filename::Ab1Gene;

#[derive(Clone, Debug)]
pub struct ItemState {
    pub button_id: widget::Id,
    pub checksums: ChecksumState,
    pub cut: bool,
    pub highlighted: bool,
    /// Gene parsed from the item's AB1 file name, filled on first use.
    pub name_gene: OnceCell<Option<Ab1Gene>>,
    pub overlaps_drag_rect: bool,
    pub pos_opt: Cell<Option<(usize, usize)>>,
    pub rect_opt: Cell<Option<Rectangle>>,
    pub selected: bool,
}

impl Default for ItemState {
    fn default() -> Self {
        Self {
            button_id: widget::Id::unique(),
            checksums: ChecksumState::default(),
            cut: false,
            highlighted: false,
            name_gene: OnceCell::new(),
            overlaps_drag_rect: false,
            pos_opt: Cell::new(None),
            rect_opt: Cell::new(None),
            selected: false,
        }
    }
}
