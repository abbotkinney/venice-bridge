//! Central registry for mesh frame policy. Type numbers are wire-stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TypeSpec {
    pub storable: bool,
    pub keep_secs: i64,
    pub directed: bool,
    /// Advisory application payload limit; the relay currently does not enforce it.
    pub max_payload: usize,
}
const H: i64 = 3600;
const DAY: i64 = 24 * H;

pub(crate) const T_HELLO: u8 = 0;
#[allow(dead_code)]
pub(crate) const T_MSG: u8 = 1;
#[allow(dead_code)]
pub(crate) const T_ACK: u8 = 2;
pub(crate) const T_SOS: u8 = 3;
pub(crate) const T_INV: u8 = 4;
pub(crate) const T_REQ: u8 = 5;
#[allow(dead_code)]
pub(crate) const T_UNKNOWN: u8 = 6;
#[allow(dead_code)]
pub(crate) const T_VNOTE: u8 = 8;
pub(crate) const T_BOARD: u8 = 9;

const UNKNOWN: TypeSpec = TypeSpec {
    storable: false,
    keep_secs: 0,
    directed: false,
    max_payload: usize::MAX,
};
const TABLE: [TypeSpec; 16] = [
    TypeSpec {
        storable: false,
        keep_secs: 0,
        directed: false,
        max_payload: 32,
    },
    TypeSpec {
        storable: true,
        keep_secs: DAY,
        directed: true,
        max_payload: 512,
    },
    TypeSpec {
        storable: true,
        keep_secs: DAY,
        directed: true,
        max_payload: 16,
    },
    TypeSpec {
        storable: true,
        keep_secs: 72 * H,
        directed: false,
        max_payload: 256,
    },
    TypeSpec {
        storable: false,
        keep_secs: 0,
        directed: false,
        max_payload: 700,
    },
    TypeSpec {
        storable: false,
        keep_secs: 0,
        directed: false,
        max_payload: 350,
    },
    UNKNOWN,
    UNKNOWN,
    TypeSpec {
        storable: true,
        keep_secs: DAY,
        directed: true,
        max_payload: 1024,
    },
    TypeSpec {
        storable: true,
        keep_secs: DAY,
        directed: false,
        max_payload: 1024,
    },
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
];

#[inline]
pub(crate) fn spec(ftype: u8) -> &'static TypeSpec {
    TABLE.get(ftype as usize).unwrap_or(&UNKNOWN)
}
#[inline]
pub(crate) fn stores(ftype: u8) -> bool {
    spec(ftype).storable
}
#[inline]
pub(crate) fn keep_for(ftype: u8) -> i64 {
    spec(ftype).keep_secs
}
#[inline]
pub(crate) fn has_dst(ftype: u8) -> bool {
    spec(ftype).directed
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn board_is_broadcast_and_stored() {
        assert!(stores(T_BOARD));
        assert_eq!(keep_for(T_BOARD), DAY);
        assert!(!has_dst(T_BOARD));
    }
    #[test]
    fn unknown_types_are_relay_only() {
        assert!(!stores(T_UNKNOWN));
        assert!(!stores(255));
        assert!(!has_dst(255));
    }
}
