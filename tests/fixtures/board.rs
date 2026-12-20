//! A trusted, in-memory teaching fixture. No file access, network or dynamic code.
use serde_json::{Value, json};

/// A class board should display only the class total. The faulty local board
/// includes the individual tally. These counts are invented.
pub struct Board {
    pub show_individual: bool,
}

impl Board {
    pub fn display(&self) -> String {
        let counts = [2, 4];
        let mut display = format!("total {}", counts.iter().sum::<u32>());
        if self.show_individual {
            display.push_str(&format!(", row one {}", counts[0]));
        }
        display
    }

    fn observation(&self, reference: &str) -> Value {
        let outcome = self.display();
        json!({"reference": reference, "outcome": outcome,
            "excerpt": format!("Board transcript {reference} | {outcome}")})
    }
}

pub fn decision(finding: &str, project: i64, run: i64, artifact: &str) -> Value {
    let control = Board {
        show_individual: false,
    };
    let initial = Board {
        show_individual: true,
    };
    let repeated = Board {
        show_individual: true,
    };
    json!({
        "finding": finding, "state":"Verified",
        "record":{
            "method":"Review the classroom board in the local teaching fixture",
            "reference":"primary-01", "expected":control.display(), "observed":initial.display(),
            "impact":"The published board includes a private row count.",
            "reproduction":{
                "project":project,"run":run,"artifact_sha256":artifact,
                "preconditions":"Two synthetic rows with counts 2 and 4",
                "steps":["Create a fresh board with the same counts","Record the board display"],
                "impact_area":"confidentiality",
                "control":control.observation("control-00"),
                "initial":initial.observation("primary-01"),
                "repeat":repeated.observation("repeat-02")
            }
        }
    })
}
