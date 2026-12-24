//! The `stream_quality` setting shared by apps whose service picks a quality
//! ladder from the device profile the app reports.

use vibecast_settings::{
    ChoiceOption, SettingDescriptor, SettingKey, SettingScope, SettingsSnapshot,
};

const KEY: SettingKey<String> = SettingKey::new("stream_quality");

/// How an app derives the device profile it reports to its service.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamQuality {
    /// Follow what the player reports it supports.
    #[default]
    Auto,
    /// Always request the service's top ladder.
    Highest,
}

impl StreamQuality {
    /// The setting to declare in the app's settings schema.
    #[must_use]
    pub fn setting(description: &str) -> SettingDescriptor {
        SettingDescriptor::Choice {
            key: KEY.as_str().to_owned(),
            label: "Stream quality".to_owned(),
            description: Some(description.to_owned()),
            scope: SettingScope::AppPlayer,
            default: "auto".to_owned(),
            choices: vec![
                ChoiceOption::new("auto", "Automatic"),
                ChoiceOption::new("highest", "Highest available"),
            ],
        }
    }

    /// The value in effect; [`StreamQuality::Auto`] when unset or unknown.
    #[must_use]
    pub fn from_snapshot(snapshot: &SettingsSnapshot) -> Self {
        match snapshot.get(KEY).ok().flatten().as_deref() {
            Some("highest") => Self::Highest,
            _ => Self::Auto,
        }
    }
}

#[cfg(test)]
mod tests {
    use vibecast_settings::{AppSettingsReader, SettingValue};

    use super::*;

    #[test]
    fn only_the_highest_choice_overrides_the_player() {
        let quality = |value: Option<SettingValue>| {
            let values = value.map(|value| (KEY.as_str().to_owned(), value));
            let reader = AppSettingsReader::fixed("app", values.into_iter().collect());
            StreamQuality::from_snapshot(&reader.snapshot())
        };
        let choice = |value: &str| Some(SettingValue::String(value.to_owned()));
        assert_eq!(quality(choice("highest")), StreamQuality::Highest);
        assert_eq!(quality(choice("auto")), StreamQuality::Auto);
        assert_eq!(quality(choice("nonsense")), StreamQuality::Auto);
        assert_eq!(quality(None), StreamQuality::Auto);
    }
}
