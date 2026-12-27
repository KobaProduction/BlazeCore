use super::*;
#[tokio::test]
async fn linear_tcp_preserves_early_data_boundaries_on_fixed_and_composed_paths() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for composed in [false, true] {
        for hops in [1, 3] {
            exercise_hops(&resolver, composed, hops).await;
        }
    }
}
async fn exercise_hops(resolver: &Arc<dyn Resolver>, composed: bool, hops: usize) {
    for early_hop in 0..hops {
        for early_data in [None, Some(vec![]), Some(vec![1, 2, 3])] {
            exercise_early_data(resolver, composed, hops, early_hop, early_data).await;
        }
    }
}
fn tcp_chain(
    calls: &Calls,
    composed: bool,
    hops: usize,
    proxy: impl Fn(usize) -> Box<dyn ProxyConnector>,
) -> ClientProxyChain {
    ClientProxyChain::new(
        (0..1 + usize::from(composed))
            .map(|index| InitialHopEntry::Proxy {
                socket: Arc::new(Socket(index, calls.clone())),
                proxy: proxy(0),
            })
            .collect(),
        (1..hops).map(|hop| vec![proxy(hop)]).collect(),
    )
}
fn check_early(
    result: std::io::Result<TcpClientSetupResult>,
    early_hop: usize,
    hops: usize,
    early_data: Option<Vec<u8>>,
) {
    if early_hop > 0 && early_hop + 1 < hops && early_data.is_some() {
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
    } else {
        let expected = if early_hop + 1 == hops {
            early_data
        } else {
            None
        };
        assert_eq!(result.unwrap().early_data, expected);
    }
}
#[tokio::test]
async fn udp_chain_preserves_preparation_order_and_ignores_intermediate_early_data() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for initial in ["direct", "wireguard", "proxy"] {
        for intermediates in [0, 2] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let chain = udp_chain(&calls, initial, intermediates);
            let target = location("target.test:53").into();
            chain
                .connect_udp_bidirectional(&resolver, target)
                .await
                .unwrap();
            let expected = udp_events(initial, intermediates);
            assert_eq!(
                *calls.lock().unwrap(),
                expected,
                "{initial}/{intermediates}"
            );
        }
    }
}
fn udp_chain(calls: &Calls, initial: &str, intermediates: usize) -> ClientProxyChain {
    let proxy = |address: &str| proxy(calls, address, false, Some(vec![1, 2, 3]));
    let socket = Arc::new(Socket(0, calls.clone()));
    let entry = match initial {
        "direct" => InitialHopEntry::Direct(socket),
        "wireguard" => InitialHopEntry::Wireguard(socket),
        "proxy" => InitialHopEntry::Proxy {
            socket,
            proxy: proxy("initial.test:80"),
        },
        _ => unreachable!(),
    };
    let mut hops = Vec::new();
    if intermediates == 2 {
        hops.push(vec![proxy("middle1.test:80")]);
        hops.push(vec![proxy("middle2.test:80")]);
    }
    hops.push(vec![proxy("final.test:80")]);
    ClientProxyChain::new(vec![entry], hops)
}
fn udp_events(initial: &str, intermediates: usize) -> Vec<String> {
    let first = if intermediates == 0 {
        "final.test:80"
    } else {
        "middle1.test:80"
    };
    let mut expected = initial_events(initial, first);
    if intermediates == 2 {
        expected.extend([
            "prepare middle1.test:80 -> middle2.test:80".into(),
            "middle1.test:80 -> middle2.test:80".into(),
            "prepare middle2.test:80 -> final.test:80".into(),
            "middle2.test:80 -> final.test:80".into(),
        ]);
    }
    expected.push("udp final.test:80 -> target.test:53".into());
    expected
}
fn initial_events(initial: &str, first: &str) -> Vec<String> {
    if initial == "proxy" {
        vec![
            format!("prepare initial.test:80 -> {first}"),
            "socket 0 -> initial.test:80".into(),
            format!("initial.test:80 -> {first}"),
        ]
    } else {
        vec![format!("socket 0 -> {first}")]
    }
}

async fn exercise_early_data(
    resolver: &Arc<dyn Resolver>,
    composed: bool,
    hops: usize,
    early_hop: usize,
    early_data: Option<Vec<u8>>,
) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let proxy = |hop| {
        proxy(
            &calls,
            &format!("hop{hop}.test:80"),
            false,
            (hop == early_hop).then(|| early_data.clone()).flatten(),
        )
    };
    let chain = tcp_chain(&calls, composed, hops, proxy);
    assert_eq!(chain.composition().is_some(), composed);
    let result = chain
        .connect_tcp(location("target.test:80").into(), resolver)
        .await;
    check_early(result, early_hop, hops, early_data);
}
