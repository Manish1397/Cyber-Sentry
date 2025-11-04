from feature_extraction import FeatureExtractor
import joblib

# Load model
model = joblib.load('models/phishing_model.pkl')
scaler = joblib.load('models/scaler.pkl')
extractor = FeatureExtractor()

def test_url(url):
    features = extractor.extract_features(url)
    scaled = scaler.transform([list(features.values())])
    prediction = model.predict(scaled)[0]
    probability = model.predict_proba(scaled)[0]
    confidence = max(probability) * 100
    
    result = "Phishing" if prediction == 1 else "Legitimate"
    print(f"\nURL: {url}")
    print(f"Prediction: {result}")
    print(f"Confidence: {confidence:.1f}%")

# Test with ANY URLs you want
test_url("https://www.spotify.com")
test_url("http://paypa1-security.tk")
test_url("https://www.udemy.com")
test_url("http://verify-account-now.ml")