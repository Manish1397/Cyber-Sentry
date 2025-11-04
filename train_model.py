import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, roc_auc_score
import joblib
from feature_extraction import FeatureExtractor
import os
import warnings
warnings.filterwarnings('ignore')

def test_on_unseen_urls(model, scaler, extractor):
    """Test model on completely new URLs it has never seen"""
    print("\n" + "="*70)
    print("🧪 TESTING ON UNSEEN URLs (Not in Training Data)")
    print("="*70)
    
    # Brand new test URLs
    unseen_tests = [
        # Legitimate - Major sites
        ("https://www.stackoverflow.com", 0, "Stack Overflow"),
        ("https://www.github.com/microsoft", 0, "GitHub Microsoft"),
        ("https://mail.yahoo.com", 0, "Yahoo Mail"),
        ("https://www.bbc.com/news", 0, "BBC News"),
        ("https://www.coursera.org/courses", 0, "Coursera"),
        
        # Phishing - Obvious patterns
        ("http://paypa1-verify.tk", 1, "PayPal typo + suspicious TLD"),
        ("http://secure-amazon-login.ml", 1, "Amazon phishing"),
        ("http://192.168.50.10/login.php", 1, "IP-based phishing"),
        ("http://google.com@malicious.tk", 1, "@ symbol redirect"),
        ("http://verify-your-netflix-account-now.xyz", 1, "Suspicious keywords"),
        
        # Phishing - Subtle patterns
        ("http://www.micros0ft.com", 1, "Microsoft with 0 instead of o"),
        ("http://account-security.paypal-verify.cf", 1, "PayPal subdomain phishing"),
        ("http://bit.ly/urgent-verify", 1, "Shortened suspicious URL"),
    ]
    
    correct = 0
    total = len(unseen_tests)
    
    print(f"\nTesting {total} URLs the model has NEVER seen before:\n")
    
    for url, expected_label, description in unseen_tests:
        features = extractor.extract_features(url)
        feature_values = scaler.transform([list(features.values())])
        
        prediction = model.predict(feature_values)[0]
        probability = model.predict_proba(feature_values)[0]
        confidence = max(probability) * 100
        
        expected = "Legitimate" if expected_label == 0 else "Phishing"
        predicted = "Legitimate" if prediction == 0 else "Phishing"
        
        is_correct = (prediction == expected_label)
        symbol = "✅" if is_correct else "❌"
        
        if is_correct:
            correct += 1
        
        print(f"{symbol} {description}")
        print(f"   URL: {url}")
        print(f"   Expected: {expected} | Predicted: {predicted} | Confidence: {confidence:.1f}%")
        print()
    
    accuracy = (correct / total) * 100
    print("="*70)
    print(f"📊 Generalization Test Results: {correct}/{total} correct ({accuracy:.1f}%)")
    print("="*70)
    
    if accuracy >= 85:
        print("🎉 Excellent! Model generalizes well to unseen URLs")
    elif accuracy >= 70:
        print("⚠️  Good, but could be improved with more diverse training data")
    else:
        print("❌ Poor generalization. Model is overfitting. Need more training data!")
    
    return accuracy

def train_phishing_detector():
    print("="*70)
    print("🚀 CyberSentry - Advanced Phishing Detection Training")
    print("="*70)
    
    # Load dataset
    print("\n📂 Loading dataset...")
    try:
        df = pd.read_csv('dataset/phishing_urls.csv')
        print(f"✅ Loaded {len(df):,} URLs")
    except FileNotFoundError:
        print("❌ Dataset not found! Please run download_dataset.py first")
        print("   Run: python download_dataset.py")
        return None
    
    # Check dataset size
    if len(df) < 500:
        print("\n⚠️  WARNING: Dataset is too small!")
        print(f"   Current size: {len(df)} URLs")
        print(f"   Recommended: 1000+ URLs")
        print(f"   Run download_dataset.py to get a larger dataset")
        print()
    
    # Display dataset statistics
    print(f"\n📊 Dataset Statistics:")
    print(f"   • Total URLs: {len(df):,}")
    legitimate_count = len(df[df['label']==0])
    phishing_count = len(df[df['label']==1])
    print(f"   • Legitimate: {legitimate_count:,} ({legitimate_count/len(df)*100:.1f}%)")
    print(f"   • Phishing: {phishing_count:,} ({phishing_count/len(df)*100:.1f}%)")
    
    # Check balance
    balance_ratio = min(legitimate_count, phishing_count) / max(legitimate_count, phishing_count)
    if balance_ratio < 0.5:
        print(f"\n⚠️  Dataset is imbalanced (ratio: {balance_ratio:.2f})")
        print(f"   This may affect model performance")
    
    # Extract features
    print("\n🔄 Extracting features from URLs...")
    extractor = FeatureExtractor()
    
    features_list = []
    failed_count = 0
    
    for idx, url in enumerate(df['url']):
        if (idx + 1) % 100 == 0 or idx == len(df) - 1:
            print(f"   Progress: {idx + 1:,}/{len(df):,} URLs", end='\r')
        
        try:
            features = extractor.extract_features(url)
            features_list.append(list(features.values()))
        except Exception as e:
            failed_count += 1
            features_list.append([0] * len(extractor.get_feature_names()))
    
    print(f"   Progress: {len(df):,}/{len(df):,} URLs ✓          ")
    if failed_count > 0:
        print(f"   ⚠️  Failed: {failed_count} URLs")
    
    # Create feature DataFrame
    feature_names = extractor.get_feature_names()
    X = pd.DataFrame(features_list, columns=feature_names)
    y = df['label']
    
    print(f"\n✅ Feature extraction complete!")
    print(f"   • Features per URL: {X.shape[1]}")
    
    # Split data - IMPORTANT: Use stratified split
    print(f"\n📊 Splitting data...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, 
        test_size=0.20,  # 20% for testing
        random_state=42, 
        stratify=y  # Maintain class distribution
    )
    
    print(f"   • Training: {len(X_train):,} samples")
    print(f"   • Testing: {len(X_test):,} samples")
    
    # Scale features
    print(f"\n🔄 Normalizing features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    print("   ✅ Features normalized")
    
    # Train model with better parameters
    print(f"\n🌲 Training Random Forest with optimized parameters...")
    model = RandomForestClassifier(
        n_estimators=300,          # More trees
        max_depth=25,              # Deeper trees
        min_samples_split=10,      # Prevent overfitting
        min_samples_leaf=4,        # Prevent overfitting
        max_features='sqrt',       # Feature randomness
        random_state=42,
        n_jobs=-1,
        class_weight='balanced',   # Handle imbalance
        bootstrap=True,            # Bootstrap sampling
        oob_score=True            # Out-of-bag score
    )
    
    model.fit(X_train_scaled, y_train)
    print("   ✅ Training complete")
    
    # Cross-validation FIRST (to check overfitting)
    print(f"\n🔄 Performing 5-Fold Cross-Validation...")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(model, X_train_scaled, y_train, cv=cv, scoring='accuracy', n_jobs=-1)
    
    print(f"   CV Scores: {[f'{s:.3f}' for s in cv_scores]}")
    print(f"   Mean CV Accuracy: {cv_scores.mean()*100:.2f}% ± {cv_scores.std()*2*100:.2f}%")
    
    if cv_scores.std() > 0.1:
        print(f"   ⚠️  High variance detected - model may be unstable")
    
    # Evaluate on test set
    print(f"\n🎯 Evaluating on test set...")
    y_pred = model.predict(X_test_scaled)
    y_pred_proba = model.predict_proba(X_test_scaled)[:, 1]
    
    test_accuracy = accuracy_score(y_test, y_pred)
    train_accuracy = model.score(X_train_scaled, y_train)
    
    print(f"\n" + "="*70)
    print(f"📊 MODEL PERFORMANCE")
    print("="*70)
    print(f"\n🎯 Training Accuracy: {train_accuracy*100:.2f}%")
    print(f"🎯 Test Accuracy: {test_accuracy*100:.2f}%")
    print(f"🎯 OOB Score: {model.oob_score_*100:.2f}%")
    
    # Check overfitting
    overfitting_gap = train_accuracy - test_accuracy
    print(f"\n📉 Overfitting Check:")
    print(f"   Gap: {overfitting_gap*100:.2f}%")
    
    if overfitting_gap > 0.15:
        print(f"   ⚠️  HIGH OVERFITTING! Model memorizing training data")
        print(f"   Solutions:")
        print(f"   1. Add more diverse training data")
        print(f"   2. Reduce model complexity")
        print(f"   3. Increase regularization")
    elif overfitting_gap > 0.05:
        print(f"   ⚠️  Moderate overfitting detected")
    else:
        print(f"   ✅ Good generalization!")
    
    try:
        auc_score = roc_auc_score(y_test, y_pred_proba)
        print(f"\n📊 ROC-AUC Score: {auc_score:.3f}")
    except:
        pass
    
    print(f"\n📈 Detailed Classification Report:")
    print("-"*70)
    report = classification_report(y_test, y_pred, 
                                   target_names=['Legitimate', 'Phishing'],
                                   digits=3)
    print(report)
    
    # Confusion Matrix
    cm = confusion_matrix(y_test, y_pred)
    print(f"📊 Confusion Matrix:")
    print(f"   True Negatives:  {cm[0][0]:,} (Legitimate ✓)")
    print(f"   False Positives: {cm[0][1]:,} (Legitimate → Phishing ✗)")
    print(f"   False Negatives: {cm[1][0]:,} (Phishing → Legitimate ✗)")
    print(f"   True Positives:  {cm[1][1]:,} (Phishing ✓)")
    
    # Feature Importance
    feature_importance = pd.DataFrame({
        'feature': feature_names,
        'importance': model.feature_importances_
    }).sort_values('importance', ascending=False)
    
    print(f"\n🔝 Top 10 Most Important Features:")
    print("-"*70)
    for idx, row in feature_importance.head(10).iterrows():
        print(f"   {row['feature']:<30} {row['importance']:.4f}")
    
    # TEST ON UNSEEN URLs
    unseen_accuracy = test_on_unseen_urls(model, scaler, extractor)
    
    # Save model
    print(f"\n💾 Saving model and components...")
    os.makedirs('models', exist_ok=True)
    joblib.dump(model, 'models/phishing_model.pkl')
    joblib.dump(scaler, 'models/scaler.pkl')
    joblib.dump(feature_names, 'models/feature_names.pkl')
    
    print("   ✅ Model: models/phishing_model.pkl")
    print("   ✅ Scaler: models/scaler.pkl")
    print("   ✅ Features: models/feature_names.pkl")
    
    print(f"\n" + "="*70)
    print("🎉 Training Complete!")
    print("="*70)
    print(f"\n📊 Final Summary:")
    print(f"   Training Accuracy: {train_accuracy*100:.1f}%")
    print(f"   Test Accuracy: {test_accuracy*100:.1f}%")
    print(f"   Unseen URL Accuracy: {unseen_accuracy:.1f}%")
    print(f"   Overfitting Gap: {overfitting_gap*100:.1f}%")
    
    if unseen_accuracy >= 80 and overfitting_gap < 0.10:
        print(f"\n✅ Model is ready for deployment!")
    else:
        print(f"\n⚠️  Model needs improvement:")
        if unseen_accuracy < 80:
            print(f"   • Low accuracy on unseen URLs - add more training data")
        if overfitting_gap >= 0.10:
            print(f"   • High overfitting - model is memorizing data")
    
    print("="*70)
    
    return model, scaler

if __name__ == "__main__":
    train_phishing_detector()