use super::*;
use crate::dns::fake_ip::FakeIpOptions;
use hickory_resolver::proto::op::{MessageType, OpCode};
pub(super) async fn reject() {
    let table = Arc::new(hosts(r#"{"v4.test": "192.0.2.3"}"#));
    let fallback = Arc::new(Fallback::default());
    let resolver = HostsResolver::wrap(table.clone(), fallback.clone());
    let contexts = [
        DnsContext::real(resolver.clone()),
        DnsContext::new(FakeIpOptions::default(), resolver.clone())
            .unwrap()
            .with_hosts(table),
    ];
    for mutation in 0..8 {
        check(&resolver, &contexts, mutation).await;
    }
    drop_responses(&resolver, contexts).await;
    assert_eq!(fallback.exchanges.load(Ordering::SeqCst), 0);
    assert_eq!(fallback.deadlines.load(Ordering::SeqCst), 0);
    unmapped(&resolver).await;
    assert_eq!(fallback.exchanges.load(Ordering::SeqCst), 3);
    assert_eq!(fallback.deadlines.load(Ordering::SeqCst), 3);
}
fn mutate(query: &mut Message, mutation: u8) -> ResponseCode {
    let record = Record::from_rdata(
        Name::from_ascii("extra.test").unwrap(),
        60,
        RData::A(rdata::A("192.0.2.4".parse().unwrap())),
    );
    match mutation {
        0 => query.metadata.truncation = true,
        1 => query.answers.push(record),
        2 => query.authorities.push(record),
        3 => query.additionals.push(record),
        4 => query.metadata.response_code = ResponseCode::NXDomain,
        5 => query.queries.insert(
            0,
            Query::query(Name::from_ascii("unmapped.test").unwrap(), RecordType::A),
        ),
        _ => return unsupported(query, mutation),
    }
    ResponseCode::FormErr
}
fn unsupported(query: &mut Message, mutation: u8) -> ResponseCode {
    match mutation {
        6 => {
            query.metadata.op_code = OpCode::Update;
            ResponseCode::Refused
        }
        _ => {
            let mut edns = Edns::new();
            edns.set_version(1);
            query.edns = Some(edns);
            ResponseCode::BADVERS
        }
    }
}
async fn check(resolver: &Arc<dyn Resolver>, contexts: &[DnsContext], mutation: u8) {
    let mut query = request("v4.test", RecordType::AAAA);
    let expected = mutate(&mut query, mutation);
    let replies = replies(resolver, contexts, query).await;
    for reply in replies {
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(
            u16::from(reply.metadata.response_code),
            u16::from(expected),
            "mutation {mutation}"
        );
        assert!(reply.answers.is_empty());
    }
}
async fn replies(
    resolver: &Arc<dyn Resolver>,
    contexts: &[DnsContext],
    query: Message,
) -> Vec<Vec<u8>> {
    let bytes = query.to_vec().unwrap();
    let mut replies = vec![
        resolver.exchange(bytes.clone()).await.unwrap(),
        resolver
            .exchange_with_deadline(bytes.clone(), tokio::time::Instant::now())
            .await
            .unwrap(),
    ];
    for context in contexts {
        for tcp in [false, true] {
            replies.push(context.exchange(bytes.clone(), tcp).await.unwrap().unwrap());
        }
    }
    replies
}
async fn drop_responses(resolver: &Arc<dyn Resolver>, contexts: [DnsContext; 2]) {
    let mut response = request("v4.test", RecordType::AAAA);
    response.metadata.message_type = MessageType::Response;
    let bytes = response.to_vec().unwrap();
    assert!(resolver.exchange(bytes.clone()).await.is_err());
    assert!(
        resolver
            .exchange_with_deadline(bytes.clone(), tokio::time::Instant::now())
            .await
            .is_err()
    );
    for context in contexts {
        let reply = context.exchange(bytes.clone(), true).await.unwrap();
        assert!(reply.is_none());
    }
}
async fn unmapped(resolver: &Arc<dyn Resolver>) {
    let mut unmapped = request("unmapped.test", RecordType::A);
    unmapped.metadata.truncation = true;
    unmapped.metadata.op_code = OpCode::Update;
    let mut other_class = request("v4.test", RecordType::A);
    other_class.queries[0].query_class = DNSClass::CH;
    for bytes in [
        vec![1, 2, 3],
        unmapped.to_vec().unwrap(),
        other_class.to_vec().unwrap(),
    ] {
        assert_eq!(resolver.exchange(bytes.clone()).await.unwrap(), bytes);
        let now = tokio::time::Instant::now();
        let answer = resolver
            .exchange_with_deadline(bytes.clone(), now)
            .await
            .unwrap();
        assert_eq!(answer, bytes);
    }
}
