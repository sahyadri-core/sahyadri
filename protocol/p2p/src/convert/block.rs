use super::error::ConversionError;
use super::header::{HeaderFormat, Versioned};
use crate::pb as sahyadri_wire;
use sahyadri_consensus_core::{block::Block, tx::Transaction};
type BlockBody = Vec<Transaction>;
// ----------------------------------------------------------------------------
// consensus_core to sahyadri_wire
// ----------------------------------------------------------------------------

impl From<(HeaderFormat, &Block)> for sahyadri_wire::BlockMessage {
    fn from(value: (HeaderFormat, &Block)) -> Self {
        let (header_format, block) = value;
        Self {
            header: Some((header_format, block.header.as_ref()).into()),
            transactions: block.transactions.iter().map(|tx| tx.into()).collect(),
            pof_receipt: Vec::new(),
        }
    }
}

impl From<(HeaderFormat, &Block, Vec<u8>)> for sahyadri_wire::BlockMessage {
    fn from(value: (HeaderFormat, &Block, Vec<u8>)) -> Self {
        let (header_format, block, pof_receipt) = value;
        Self {
            header: Some((header_format, block.header.as_ref()).into()),
            transactions: block.transactions.iter().map(|tx| tx.into()).collect(),
            pof_receipt,
        }
    }
}
impl From<&BlockBody> for sahyadri_wire::BlockBodyMessage {
    fn from(block_body: &BlockBody) -> Self {
        Self { transactions: block_body.iter().map(|tx| tx.into()).collect() }
    }
}

// ----------------------------------------------------------------------------
// sahyadri_wire to consensus_core
// ----------------------------------------------------------------------------

impl TryFrom<Versioned<sahyadri_wire::BlockMessage>> for Block {
    type Error = ConversionError;

    fn try_from(value: Versioned<sahyadri_wire::BlockMessage>) -> Result<Self, Self::Error> {
        let Versioned(header_format, block) = value;
        let header = block.header.ok_or(ConversionError::NoneValue)?;
        Ok(Self::new(
            Versioned(header_format, header).try_into()?,
            block.transactions.into_iter().map(|i| i.try_into()).collect::<Result<Vec<Transaction>, Self::Error>>()?,
        ))
    }
}

impl TryFrom<sahyadri_wire::BlockBodyMessage> for BlockBody {
    type Error = ConversionError;
    fn try_from(body_message: sahyadri_wire::BlockBodyMessage) -> Result<Self, Self::Error> {
        let blk_body: BlockBody =
            body_message.transactions.into_iter().map(|i| i.try_into()).collect::<Result<Vec<Transaction>, ConversionError>>()?;
        Ok(blk_body)
    }
}
