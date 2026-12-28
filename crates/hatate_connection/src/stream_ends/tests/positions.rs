//! Both orders of every disjoint pair, across segment boundaries as well.
use crate::stream_ends::component::{Pair, Remove};
use nitori_driver::nitori_hetero::{
    list::list,
    position::{In, Next},
};

#[test]
fn disjoint_pairs_across_segments_and_after_removal() {
    let mut list = list![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let pair = Pair::<Next<In<3>>, Next<Next<In<6>>>>::pair(&mut list);
    assert_eq!((*pair.first, *pair.second), (5, 15));
    *pair.second = 20;
    let pair = Pair::<Next<Next<In<6>>>, In<1>>::pair(&mut list);
    assert_eq!((*pair.first, *pair.second), (20, 1));
    let mut rest = Remove::<Next<In<4>>>::remove_at(list).rest;
    let pair = Pair::<In<0>, Next<Next<In<6>>>>::pair(&mut rest);
    assert_eq!((*pair.first, *pair.second), (0, 20));
}

#[test]
fn every_pair_and_removal_in_each_segment_shape() {
    macro_rules! check {
        ($shape:ident $len:tt $all:tt [$(($item:ident $i:tt))+]) => {{
            let mut values = list![$($i,)+ 7, 8, 9, 10, 11, 12, 13];
            check!(@pairs values [$(($item $i))+]);
            $(
                let shorter = Remove::<In<$i>>::remove_at(values);
                assert_eq!(shorter.value, $i);
                let first = Remove::<In<0>>::remove_at(shorter.rest);
                assert_eq!(first.value, if $i != 0 { 0 } else if $len == 1 { 7 } else { 1 });
            )+
        }};
        (@pairs $values:ident []) => {};
        (@pairs $values:ident [($x:ident $i:tt) $(($y:ident $j:tt))*]) => {
            $(
                let pair = Pair::<In<$i>, In<$j>>::pair(&mut $values);
                assert_eq!((*pair.first, *pair.second), ($i, $j));
                let pair = Pair::<In<$j>, In<$i>>::pair(&mut $values);
                assert_eq!((*pair.first, *pair.second), ($j, $i));
            )*
            let pair = Pair::<Next<In<6>>, In<$i>>::pair(&mut $values);
            assert_eq!((*pair.first, *pair.second), (13, $i));
            let pair = Pair::<In<$i>, Next<In<0>>>::pair(&mut $values);
            assert_eq!((*pair.first, *pair.second), ($i, 7));
            check!(@pairs $values [$(($y $j))*]);
        };
    }
    crate::protocol::positions::for_positioned_shapes!(check);
}
