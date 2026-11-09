use binius_field::Field;
use binius_ip::channel::{Error, IPVerifierChannel};
use echo_wave62_verifier::transcript::{IPVerifierChannel as Independent, Reader};

use crate::B128;

pub(crate) struct Channel(pub Reader);

impl IPVerifierChannel<B128> for Channel {
    type Elem = B128;

    fn recv_one(&mut self) -> Result<B128, Error> {
        self.0
            .recv_one()
            .map(|x| B128::new(x.into()))
            .map_err(|_| Error::ProofEmpty)
    }

    fn sample(&mut self) -> B128 {
        B128::new(self.0.sample().into())
    }

    fn observe_one(&mut self, value: B128) -> B128 {
        self.0.challenger.absorb(&u128::from(value).to_le_bytes());
        value
    }

    fn assert_zero(&mut self, value: B128) -> Result<(), Error> {
        if value == B128::ZERO {
            Ok(())
        } else {
            Err(Error::InvalidAssert)
        }
    }
}
