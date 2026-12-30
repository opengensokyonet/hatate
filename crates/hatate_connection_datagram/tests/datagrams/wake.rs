use super::*;

#[test]
fn a_waiting_receiver_and_its_clone_are_woken_when_a_datagram_comes() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut first = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut second = first.clone();
    let (first_woken, first_waker) = CountingWaker::new();
    let (second_woken, second_waker) = CountingWaker::new();
    let mut first_waiting = pin!(receive(&mut first));
    let mut second_waiting = pin!(receive(&mut second));
    assert!(poll_with(first_waiting.as_mut(), &first_waker).is_pending());
    assert!(poll_with(second_waiting.as_mut(), &second_waker).is_pending());
    send(
        &mut streams
            .client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"one"),
    )
    .unwrap();
    settle(&client, &server);
    assert_eq!((first_woken.woken(), second_woken.woken()), (1, 1));
    let Poll::Ready(Ok(Some(received))) = poll_with(first_waiting.as_mut(), &first_waker) else {
        panic!("the datagram is queued");
    };
    assert_eq!(bytes(received), b"one");
    assert!(poll_with(second_waiting.as_mut(), &second_waker).is_pending());
}

#[test]
fn a_waiting_receiver_is_woken_when_the_receiving_side_closes() {
    let (client, server) = default_pair();
    let Streams {
        client_receive: _client_receive,
        client_send,
        mut server_receive,
        server_send: _server_send,
    } = request_streams(&client, &server);
    let mut receiver = server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let (woken, waker) = CountingWaker::new();
    let mut waiting = pin!(receive(&mut receiver));
    assert!(poll_with(waiting.as_mut(), &waker).is_pending());
    finish(client_send);
    read_to_end(&client, &server, &mut server_receive);
    assert_eq!(woken.woken(), 1);
    assert!(matches!(
        poll_with(waiting.as_mut(), &waker),
        Poll::Ready(Ok(None))
    ));
}

#[test]
fn a_waiting_receiver_is_woken_when_the_connection_ends() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut receiver = streams
        .client_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let (woken, waker) = CountingWaker::new();
    let mut waiting = pin!(receive(&mut receiver));
    assert!(poll_with(waiting.as_mut(), &waker).is_pending());
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());
    assert_eq!(woken.woken(), 1);
    assert!(matches!(
        poll_with(waiting.as_mut(), &waker),
        Poll::Ready(Ok(None))
    ));
}
