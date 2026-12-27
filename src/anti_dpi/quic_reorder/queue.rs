use super::*;
pub(super) struct SendQueue {
    pub(super) originals: Box<Originals>,
    pub(super) reordered: bool,
    pub(super) pacing: Option<SendPacing>,
}

impl SendQueue {
    pub(super) fn new(
        mut originals: Box<Originals>,
        timer: Pin<Box<Sleep>>,
        validated: bool,
        budget: QuicReorderBudget,
    ) -> Self {
        let validated = validated && originals.packet_number_span() <= MAX_REORDER_PN_SPAN;
        let reordered = validated && originals.order_for_send(budget.initial_order());
        let pacing = budget
            .inter_send_delay_ms()
            .filter(|_| validated)
            .map(|delay_ms| SendPacing {
                timer,
                delay: Duration::from_millis(u64::from(delay_ms)),
                armed: false,
            });
        Self {
            originals,
            reordered,
            pacing,
        }
    }
}

pub(super) struct SendPacing {
    timer: Pin<Box<Sleep>>,
    delay: Duration,
    armed: bool,
}

impl SendPacing {
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.armed {
            self.timer.as_mut().poll(cx)
        } else {
            Poll::Ready(())
        }
    }

    pub(super) fn accepted(&mut self) {
        self.timer.as_mut().reset(Instant::now() + self.delay);
        self.armed = true;
    }
}

pub(super) struct StagedOriginal {
    pub(super) payload: Box<[u8]>,
    pub(super) packet_number: u64,
}

pub(super) struct Originals {
    pub(super) packets: [Option<StagedOriginal>; QuicReorderBudget::MAX_INITIAL_DATAGRAMS as usize],
    pub(super) count: u8,
}

impl Originals {
    pub(super) fn new(payload: &[u8], packet_number: u64) -> Box<Self> {
        let mut originals = Box::new(Self {
            packets: [const { None }; QuicReorderBudget::MAX_INITIAL_DATAGRAMS as usize],
            count: 0,
        });
        originals.push(payload, packet_number);
        originals
    }

    pub(super) fn push(&mut self, payload: &[u8], packet_number: u64) {
        self.packets[usize::from(self.count)] = Some(StagedOriginal {
            payload: payload.into(),
            packet_number,
        });
        self.count += 1;
    }

    pub(super) fn first_payload(&self) -> &[u8] {
        &self.packets[0]
            .as_ref()
            .expect("held first original")
            .payload
    }

    fn packet_number_span(&self) -> u64 {
        let first = self.packets[0].as_ref().expect("held first original");
        let last = self.packets[usize::from(self.count) - 1]
            .as_ref()
            .expect("held last original");
        last.packet_number - first.packet_number
    }

    pub(super) fn order_for_send(&mut self, order: Option<&[u8]>) -> bool {
        let Some(order) = order else {
            self.packets[..usize::from(self.count)].reverse();
            return self.count > 1;
        };
        let mut originals = std::mem::take(&mut self.packets);
        let indices = order
            .iter()
            .copied()
            .filter(|&position| position <= self.count)
            .map(|position| usize::from(position - 1));
        let mut reordered = false;
        for (next, previous) in indices.enumerate() {
            self.packets[next] = originals[previous].take();
            reordered |= next != previous;
        }
        reordered
    }
}
impl SendQueue {
    pub(super) fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut dyn AsyncMessageStream,
        mut retry: Option<&mut RetryWatch>,
    ) -> Poll<io::Result<()>> {
        for packet in &mut self.originals.packets {
            let Some(original) = packet else {
                continue;
            };
            if let Some(pacing) = &mut self.pacing {
                ready!(pacing.poll(cx));
            }
            ready!(Pin::new(&mut *inner).poll_write_message(cx, &original.payload))?;
            if let Some(pacing) = &mut self.pacing {
                pacing.accepted();
            }
            record_native_acceptance(retry.as_deref_mut(), original.packet_number);
            *packet = None;
        }
        Poll::Ready(Ok(()))
    }
    pub(super) fn report(&self, inner: &dyn AsyncMessageStream, budget: QuicReorderBudget) {
        if self.reordered {
            let count = self.originals.count;
            note_udp(
                inner,
                DatagramStrategy::QuicInitialReorder(budget),
                if count == 2 {
                    NoteEvent::InitialPairReordered
                } else {
                    NoteEvent::InitialFlightReordered(count)
                },
            );
        }
    }
}
