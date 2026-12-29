#[cfg(test)]
mod tests {
    use atto_tenant_policy::{parse, PREFIX};
    fn field(b: &mut Vec<u8>, s: &str) {
        b.extend((s.len() as u32).to_be_bytes());
        b.extend(s.as_bytes())
    }
    fn request() -> Vec<u8> {
        let mut b = PREFIX.to_vec();
        b.extend([1; 32]);
        field(&mut b, "tenant");
        field(&mut b, "domain");
        b.extend(1u64.to_be_bytes());
        b.extend(2u64.to_be_bytes());
        field(&mut b, &"a".repeat(64));
        field(&mut b, &"b".repeat(64));
        b.extend(3u64.to_be_bytes());
        field(&mut b, "shared_process");
        b.extend(30000000000u64.to_be_bytes());
        b
    }
    #[test]
    fn truncated_or_extended() {
        let mut b = request();
        for i in 0..b.len() {
            assert!(parse(&b[..i]).is_none())
        }
        b.push(0);
        assert!(parse(&b).is_none())
    }
    #[test]
    fn only_nonce_is_excluded() {
        let mut b = request();
        let fp = parse(&b).unwrap().fingerprint;
        b[PREFIX.len()] ^= 1;
        assert_eq!(fp, parse(&b).unwrap().fingerprint);
        *b.last_mut().unwrap() ^= 1;
        assert_ne!(fp, parse(&b).unwrap().fingerprint)
    }
    #[test]
    fn frame_bounds() {
        for n in [0u32, 16385, u32::MAX] {
            assert!(atto_tenant_broker::frame(n.to_be_bytes().as_slice()).is_err())
        }
    }
    #[test]
    fn sibling_placement() {
        use atto_hardware_security::can_reserve;
        assert!(can_reserve("a", false, &[Some("a"), None]));
        assert!(!can_reserve("a", true, &[Some("a")]));
        assert!(!can_reserve("a", false, &[Some("b")]))
    }
    #[test]
    fn missing_evidence() {
        assert!(atto_hardware_security::inventory(std::path::Path::new("/dev/null")).is_err())
    }
    #[test]
    fn deny_worker() {
        use atto_tenant_worker::launch;
        let p = std::path::Path::new("/bin/true");
        assert!(launch(p, [0; 32], false).is_err());
        assert!(launch(p, [0; 32], true).is_err())
    }
}
#[cfg(test)]
mod wire {
    use ring::signature::{self, KeyPair};
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };
    fn fixture() -> Vec<Vec<u8>> {
        include_str!("../grant.fixture")
            .lines()
            .map(|s| {
                (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                    .collect()
            })
            .collect()
    }
    #[test]
    fn java_signature() {
        let v = fixture();
        let p = atto_tenant_policy::parse(&v[0]).unwrap();
        assert_eq!(
            (p.tenant, p.domain, p.nanos),
            ("tenant", "domain", 30000000000)
        );
        signature::UnparsedPublicKey::new(&signature::ED25519, &v[1])
            .verify(&v[0], &v[2])
            .unwrap();
    }
    #[test]
    fn broker_revokes() {
        let v = fixture();
        let expected = atto_tenant_policy::parse(&v[0]).unwrap().fingerprint;
        let (mut a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let uid = atto_tenant_broker::peer(&a).unwrap();
        let key = signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public = key.public_key().as_ref().to_vec();
        let h = std::thread::spawn(move || {
            let calls = std::cell::Cell::new(0);
            atto_tenant_broker::serve(b, &key, |u, d, _| {
                assert_eq!(u, uid);
                assert_eq!(d, expected);
                calls.set(calls.get() + 1);
                (calls.get() <= 2).then_some(1)
            })
            .unwrap()
        });
        a.write_all(&(v[0].len() as u32).to_be_bytes()).unwrap();
        a.write_all(&v[0]).unwrap();
        let mut sig = [0; 64];
        a.read_exact(&mut sig).unwrap();
        signature::UnparsedPublicKey::new(&signature::ED25519, public)
            .verify(&v[0], &sig)
            .unwrap();
        assert_eq!(a.read(&mut [0]).unwrap(), 0);
        h.join().unwrap()
    }
}
